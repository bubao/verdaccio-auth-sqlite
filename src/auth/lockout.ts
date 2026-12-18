import type { LoginAttemptRow, SqliteStore } from '../db';

/** 锁定策略（与插件配置 max_login_failures / lockout_minutes 对应） */
export interface LockoutPolicy {
	maxLoginFailures: number;
	lockoutMinutes: number;
}

/** 当前是否处于锁定期内 */
export function isAccountLocked(attempt: LoginAttemptRow | null, now: number = Date.now()): boolean {
	return Boolean(attempt?.locked_until !== null && attempt?.locked_until !== undefined && attempt.locked_until > now);
}

/**
 * 记录一次认证失败：累计到阈值即写入锁定截止时间，否则只累加计数。
 * maxLoginFailures <= 0 表示关闭防爆破，不写库。
 */
export function recordFailedAttempt(
	store: SqliteStore,
	username: string,
	attempt: LoginAttemptRow | null,
	policy: LockoutPolicy,
	now: number = Date.now(),
): void {
	if (policy.maxLoginFailures <= 0) {
		return;
	}
	const fails = (attempt?.fails ?? 0) + 1;
	if (fails >= policy.maxLoginFailures) {
		store.setLoginAttempt(username, 0, now + policy.lockoutMinutes * 60_000);
	} else {
		store.setLoginAttempt(username, fails, null);
	}
}

/** 认证成功后清除残留计数 / 锁定（无任何残留时不写库）。 */
export function clearStaleAttempt(store: SqliteStore, username: string, attempt: LoginAttemptRow | null): void {
	if (attempt && (attempt.fails > 0 || attempt.locked_until !== null)) {
		store.clearLoginAttempt(username);
	}
}
