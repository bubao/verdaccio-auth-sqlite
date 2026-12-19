import { getForbidden, getInternalError, getUnauthorized } from '@verdaccio/commons-api';
import type { AuthAccessCallback, RemoteUser } from '@verdaccio/types';
import type { AuthPluginPackage } from '../../types/index';
import type { AuthServiceOptions } from './types';
import { resolveAccountBlock } from './shared';

/**
 * 创建包级授权函数（供 allow_access / allow_publish / allow_unpublish 复用）。
 *
 * 规则：包未登记或无任何授权记录时按 `default_policy`（缺省放行）；一旦命中
 * 精确登记或 `@scope/*` 通配登记的授权记录，要求命中用户直授或用户所在分组，
 * 匿名调用一律拒绝。
 *
 * 授权前统一过账号状态门禁：被禁用或口令已过期的账号即便持有有效 Bearer
 * token 也一律拒绝（Verdaccio token 不可撤销，状态门禁是唯一的实时拦截点）。
 */
export function createAuthorize(options: AuthServiceOptions) {
	const { store, logger, t, audit, defaultPolicy, passwordMaxAgeDays } = options;
	return (user: RemoteUser, pkg: AuthPluginPackage, cb: AuthAccessCallback): void => {
		if (!user?.name) {
			logger.warn({ pkg: pkg?.name }, `[auth-sqlite] ${t('log.access.anonymous', { pkg: pkg?.name ?? '' })}`);
			// 匿名一律拒绝，回传 401（宿主据此要求客户端先认证）
			cb(getUnauthorized(t('error.generic')), false);
			return;
		}
		try {
			const record = store.findByUsername(user.name);
			// 账号不存在：与未授权同处理（403），不额外区分「不存在」以免枚举
			if (record) {
				const blockReason = resolveAccountBlock(record, passwordMaxAgeDays);
				if (blockReason !== null) {
					const message =
						blockReason === 'disabled' ? t('error.account_disabled') : t('error.password_expired');
					logger.warn(
						{ username: user.name, pkg: pkg?.name, reason: blockReason },
						`[auth-sqlite] ${t('log.access.blocked', { username: user.name, pkg: pkg?.name ?? '', reason: blockReason })}`,
					);
					audit(`access.${blockReason}`, { username: user.name, packageName: pkg?.name ?? '' });
					// 已认证但账号不可用：403，与「匿名 401」区分开
					cb(getForbidden(message), false);
					return;
				}
			}
			const granted = record ? store.isPackageGranted(record, pkg?.name ?? '', defaultPolicy) : false;
			if (granted) {
				cb(null, true);
				return;
			}
			logger.warn(
				{ username: user.name, pkg: pkg?.name },
				`[auth-sqlite] ${t('log.access.denied', { username: user.name, pkg: pkg?.name ?? '' })}`,
			);
			audit('access.denied', { username: user.name, packageName: pkg?.name ?? '' });
			// 已认证但未获授权：403，与「匿名 401」区分开
			cb(getForbidden(t('error.generic')), false);
		} catch (error) {
			logger.error(
				{ error, username: user.name, pkg: pkg?.name },
				`[auth-sqlite] ${t('log.access.failed', { username: user.name })}`,
			);
			cb(getInternalError(t('error.generic')), false);
		}
	};
}
