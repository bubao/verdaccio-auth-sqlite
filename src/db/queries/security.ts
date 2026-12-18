import type Database from 'better-sqlite3';
import type { LockedAccountRow, LoginAttemptRow } from '../types';

/** 安全域查询：登录失败计数 / 锁定窗口与异常账号总览。 */
export interface SecurityQueries {
	getLoginAttempt(username: string): LoginAttemptRow | null;
	setLoginAttempt(username: string, fails: number, lockedUntil: number | null): void;
	clearLoginAttempt(username: string): void;
	lockedAccounts(): LockedAccountRow[];
}

export function createSecurityQueries(db: Database.Database): SecurityQueries {
	return {
		/**
		 * 读取某账号的登录失败计数与锁定状态。
		 * @returns 尝试记录；无记录返回 null
		 */
		getLoginAttempt(username) {
			const row = db
				.prepare(
					'SELECT username, fails, locked_until, updated_at FROM login_attempts WHERE username = ? LIMIT 1',
				)
				.get(username) as LoginAttemptRow | undefined;
			return row ?? null;
		},

		/**
		 * 写入（或更新）某账号的登录失败计数 / 锁定截止时间。
		 * @param fails 连续失败次数（锁定时通常为 0）
		 * @param lockedUntil 锁定截止的 Unix 毫秒时间戳；null 表示不锁定
		 */
		setLoginAttempt(username, fails, lockedUntil) {
			db.prepare(
				`INSERT INTO login_attempts (username, fails, locked_until) VALUES (?, ?, ?)
				 ON CONFLICT(username) DO UPDATE SET fails = excluded.fails, locked_until = excluded.locked_until, updated_at = CURRENT_TIMESTAMP`,
			).run(username, fails, lockedUntil);
		},

		/** 清除某账号的失败计数与锁定（认证成功后调用）。 */
		clearLoginAttempt(username) {
			db.prepare('DELETE FROM login_attempts WHERE username = ?').run(username);
		},

		/** 有失败计数或仍在锁定期内的账号（security:status 用）。 */
		lockedAccounts() {
			return db
				.prepare(
					'SELECT u.username AS username, a.fails AS fails, a.locked_until AS locked_until FROM login_attempts a JOIN users u ON u.username = a.username WHERE a.fails > 0 OR a.locked_until IS NOT NULL ORDER BY a.locked_until DESC, a.fails DESC',
				)
				.all() as LockedAccountRow[];
		},
	};
}
