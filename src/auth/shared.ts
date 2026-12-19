import type { SqliteStore, UserRow } from '../db';
import { verifyPassword } from '../password';

/**
 * 按用户名 + 明文口令查找用户。
 * @param store 数据访问层（findByCredentials 内部完成常量时间校验）
 * @param username 登录用户名
 * @param password 明文口令
 * @param secret PBKDF2 pepper（配置 password_secret）
 * @returns 匹配的用户记录；用户不存在或口令错误时返回 null
 */
export function findUserByCredentials(
	store: SqliteStore,
	username: string,
	password: string,
	secret: string,
): UserRow | null {
	return store.findByCredentials(username, password, secret);
}

/** 账号被门禁拒绝的原因：禁用优先于过期，二者互斥 */
export type AccountBlockReason = 'disabled' | 'expired' | null;

/**
 * 把库内时间文本解析为 Unix 毫秒，固定按 UTC 口径。
 *
 * SQLite `CURRENT_TIMESTAMP` / `datetime('now')` 产出**无时区标记的 UTC 文本**
 * （`YYYY-MM-DD HH:MM:SS`），直接 `new Date(text)` 会按宿主机本地时区解释：
 * 本机 UTC+8 实测 `new Date('2026-12-20 02:00:00')` 得 `2026-12-19T18:00:00Z`，
 * 过期判定整体偏移一个时区。故无 `T`/`Z` 的一律补 `Z` 显式按 UTC 解析；
 * ISO（带 `T`，如 `invites.expires_at` 存的 `toISOString()`）原样解析。
 * 无法解析时返回 NaN，由调用方按「不触发过期」处理。
 */
export function parseStoredTime(value: string): number {
	const normalized = value.includes('T') ? value : `${value.replace(' ', 'T')}Z`;
	return new Date(normalized).getTime();
}

/**
 * 等成本假校验：账号不存在时用固定假哈希完整跑一遍 PBKDF2。
 *
 * 目的是让「账号存在」与「账号不存在」两条路径的耗时同量级——否则攻击者可用
 * 响应时间差异枚举出已注册的用户名。迭代数取当前配置（与真实校验一致），
 * 固定盐 / 摘要仅用于触发同一条计算路径，比较结果必为否。
 *
 * @param secret PBKDF2 pepper（配置 password_secret）
 * @param iterations PBKDF2 迭代数（配置 password_iterations）
 * @param password 登录提交的明文口令
 */
export function consumeDummyVerification(secret: string, iterations: number, password: string): void {
	const dummyHash = `v1$${iterations}$${'0'.repeat(32)}$${'0'.repeat(128)}`;
	verifyPassword(dummyHash, password, secret);
}

/**
 * 判定账号当前是否处于「不允许访问」状态，供认证、改密与包级授权复用同一口径。
 *
 * 规则与 {@link ./authenticate.ts} 的登录链路保持一致：
 * - `disabled_at` 非空即禁用（该列可空，旧 mock / 历史数据缺列时按启用处理）；
 * - `password_max_age_days > 0` 且 `password_changed_at` 距今超过阈值即视为过期，
 *   强制先改密再放行（迁移后旧库的回填值为 1970，会立刻触发，符合预期）。
 *
 * @param record findByUsername 的完整记录（须含 disabled_at / password_changed_at）
 * @param passwordMaxAgeDays 口令最大存活天数；0 表示不启用过期策略
 * @param now 当前时间（毫秒），测试可注入
 * @returns 拒绝原因；账号可用时返回 null
 */
export function resolveAccountBlock(
	record: UserRow,
	passwordMaxAgeDays: number,
	now: number = Date.now(),
): AccountBlockReason {
	if (record.disabled_at != null) {
		return 'disabled';
	}
	if (passwordMaxAgeDays > 0) {
		const changedAt = parseStoredTime(record.password_changed_at);
		if (Number.isFinite(changedAt) && now - changedAt > passwordMaxAgeDays * 86_400_000) {
			return 'expired';
		}
	}
	return null;
}
