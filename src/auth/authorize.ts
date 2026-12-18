import { getForbidden, getInternalError, getUnauthorized } from '@verdaccio/commons-api';
import type { AuthAccessCallback, RemoteUser } from '@verdaccio/types';
import type { AuthPluginPackage } from '../../types/index';
import type { AuthServiceOptions } from './types';

/**
 * 创建包级授权函数（供 allow_access / allow_publish / allow_unpublish 复用）。
 *
 * 规则：包未登记或无任何授权记录时按 `default_policy`（缺省放行）；一旦命中
 * 精确登记或 `@scope/*` 通配登记的授权记录，要求命中用户直授或用户所在分组，
 * 匿名调用一律拒绝。
 */
export function createAuthorize(options: AuthServiceOptions) {
	const { store, logger, t, audit, defaultPolicy } = options;
	return (user: RemoteUser, pkg: AuthPluginPackage, cb: AuthAccessCallback): void => {
		if (!user?.name) {
			logger.warn({ pkg: pkg?.name }, `[auth-sqlite] ${t('log.access.anonymous', { pkg: pkg?.name ?? '' })}`);
			// 匿名一律拒绝，回传 401（宿主据此要求客户端先认证）
			cb(getUnauthorized(t('error.generic')), false);
			return;
		}
		try {
			const record = store.findByUsername(user.name);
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
