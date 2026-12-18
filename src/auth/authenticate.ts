import { getInternalError } from '@verdaccio/commons-api';
import type { AuthCallback } from '@verdaccio/types';
import type { AuthServiceOptions } from './types';
import { findUserByCredentials } from './shared';
import { clearStaleAttempt, isAccountLocked, recordFailedAttempt } from './lockout';

/**
 * 创建认证函数：校验用户口令，成功时通过回调返回其所在分组名列表。
 * 含锁定窗口、失败计数与口令有效期策略；异常统一回传统一文案。
 */
export function createAuthenticate(options: AuthServiceOptions) {
	const { store, logger, t, audit, passwordSecret, maxLoginFailures, lockoutMinutes, passwordMaxAgeDays } = options;
	return (username: string, password: string, cb: AuthCallback): void => {
		try {
			// 仅对存在的账号计数，避免攻击者利用锁定窗口探测用户名是否存在
			const record = store.findByUsername(username);
			if (!record) {
				logger.debug({ username }, `[auth-sqlite] ${t('log.auth.user_not_found', { username })}`);
				cb(getInternalError(t('error.generic')), false);
				return;
			}
			// 禁用账号：优先于锁定判定拒绝（disabled_at 为可空列，旧 mock/数据缺列时按启用处理）
			if (record.disabled_at != null) {
				logger.warn({ username }, `[auth-sqlite] ${t('log.auth.disabled', { username })}`);
				audit('auth.disabled', { username });
				cb(getInternalError(t('error.account_disabled')), false);
				return;
			}
			const attempt = store.getLoginAttempt(username);
			if (isAccountLocked(attempt)) {
				logger.warn({ username }, `[auth-sqlite] ${t('log.auth.locked', { username })}`);
				audit('auth.locked', { username });
				cb(getInternalError(t('error.generic')), false);
				return;
			}
			const user = findUserByCredentials(store, username, password, passwordSecret);
			if (!user) {
				const fails = (attempt?.fails ?? 0) + 1;
				recordFailedAttempt(store, username, attempt, { maxLoginFailures, lockoutMinutes });
				if (maxLoginFailures > 0 && fails >= maxLoginFailures) {
					logger.warn(
						{ username, fails },
						`[auth-sqlite] ${t('log.auth.locked_for', { username, fails, minutes: lockoutMinutes })}`,
					);
				} else {
					logger.debug({ username }, `[auth-sqlite] ${t('log.auth.bad_password', { username })}`);
				}
				audit('auth.failure', { username, detail: { fails } });
				cb(getInternalError(t('error.generic')), false);
				return;
			}
			// 口令过期策略：超过 password_max_age_days 的账号强制先改密
			// （用 findByUsername 的完整记录；findByCredentials 的返回可能不含该列）
			if (passwordMaxAgeDays > 0) {
				const changedAt = new Date(record.password_changed_at).getTime();
				if (Number.isFinite(changedAt) && Date.now() - changedAt > passwordMaxAgeDays * 86_400_000) {
					logger.warn({ username }, `[auth-sqlite] ${t('log.auth.expired', { username })}`);
					audit('auth.expired', { username });
					cb(getInternalError(t('error.password_expired')), false);
					return;
				}
			}
			clearStaleAttempt(store, username, attempt);
			audit('auth.success', { username });
			const groups = store.groupsOf(user.id);
			// Verdaccio 的 @verdaccio/auth 把「分组数组为空」当作本插件认证失败并回退下一个
			// 插件（默认 htpasswd 直接拒绝），因此无显式分组的账号以用户名兜底——与官方
			// verdaccio-htpasswd 认证成功时回传 [username] 的约定一致。
			cb(null, groups.length > 0 ? groups : [user.username]);
		} catch (error) {
			logger.error({ error, username }, `[auth-sqlite] ${t('log.auth.failed', { username })}`);
			cb(getInternalError(t('error.generic')), false);
		}
	};
}
