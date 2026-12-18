import * as crypto from 'crypto';

/** 默认 PBKDF2 迭代次数（可通过配置 password_iterations 调整） */
export const DEFAULT_PBKDF2_ITERATIONS = 10000;
const PBKDF2_KEY_LENGTH = 64;
const PBKDF2_DIGEST = 'sha512';
const SALT_BYTES = 16;
/** 旧版格式：PBKDF2(全局 secret) 的裸 hex，升级后仍可按此校验 */
const LEGACY_ITERATIONS = 10000;
/** 新版哈希前缀：v1$<iterations>$<saltHex>$<digestHex> */
const HASH_PREFIX = 'v1$';

/**
 * 密码强度策略（所有项可选；未配置的项不校验，保证向后兼容）。
 */
export interface PasswordPolicy {
	/** 最小长度 */
	minLength?: number;
	/** 同时包含大写与小写字母 */
	requireMixedCase?: boolean;
	/** 至少一位数字 */
	requireNumber?: boolean;
}

/**
 * 未通过的单项校验（code 与 i18n 消息键 `policy.<code>` 对应）。
 * 判别联合：仅 min_length 携带期望长度。
 */
export type PasswordIssue = { code: 'min_length'; expected: number } | { code: 'mixed_case' } | { code: 'number' };

export type PasswordCheck = { ok: true } | { ok: false; issues: PasswordIssue[] };

/**
 * 校验明文口令是否满足策略，返回结构化的未通过项。
 *
 * 文案不在此处生成：调用方拿到 issues 后用 i18n 目录渲染
 * （`policy.<code>`），从而让插件与 CLI 各自按语言输出。
 */
export function checkPassword(password: string, policy: PasswordPolicy): PasswordCheck {
	const issues: PasswordIssue[] = [];
	if (policy.minLength !== undefined && password.length < policy.minLength) {
		issues.push({ code: 'min_length', expected: policy.minLength });
	}
	if (policy.requireMixedCase === true && !(/[a-z]/.test(password) && /[A-Z]/.test(password))) {
		issues.push({ code: 'mixed_case' });
	}
	if (policy.requireNumber === true && !/[0-9]/.test(password)) {
		issues.push({ code: 'number' });
	}
	return issues.length === 0 ? { ok: true } : { ok: false, issues };
}

/** 常量时间比较两个十六进制串（长度不等或空串直接判否） */
function equalHex(left: string, right: string): boolean {
	const a = Buffer.from(left, 'hex');
	const b = Buffer.from(right, 'hex');
	return a.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
}

/** 常量时间比较两个明文字符串（兼容早期无哈希直接存明文的历史数据） */
function equalText(left: string, right: string): boolean {
	const a = Buffer.from(left, 'utf8');
	const b = Buffer.from(right, 'utf8');
	return a.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
}

/**
 * 生成口令哈希：`v1$<迭代数>$<随机盐 hex>$<摘要 hex>`。
 *
 * 每个账号使用独立随机盐，secret 作为额外 pepper 参与 KDF；即使 secret 为空也会加盐，
 * 不再存在「空 secret 即明文存储」的降级路径。迭代数可配（默认 10000）。
 */
export function hashPassword(password: string, secret = '', iterations: number = DEFAULT_PBKDF2_ITERATIONS): string {
	const salt = crypto.randomBytes(SALT_BYTES).toString('hex');
	const digest = crypto
		.pbkdf2Sync(password, `${salt}:${secret}`, iterations, PBKDF2_KEY_LENGTH, PBKDF2_DIGEST)
		.toString('hex');
	return `${HASH_PREFIX}${iterations}$${salt}$${digest}`;
}

/**
 * 校验库中存储的口令记录，兼容三种历史形态：
 * 1. 当前格式 `v1$...`：按记录内的迭代数与随机盐重算比对；
 * 2. 旧格式：PBKDF2(全局 secret, 10000) 的 128 位 hex；
 * 3. 更早期的明文存储（测试库遗留）：常量时间直接比对。
 */
export function verifyPassword(stored: string, password: string, secret = ''): boolean {
	if (stored.startsWith(HASH_PREFIX)) {
		const parts = stored.split('$');
		if (parts.length !== 4) {
			return false;
		}
		const iterations = Number(parts[1]);
		const salt = parts[2];
		if (!Number.isInteger(iterations) || iterations <= 0 || !/^[0-9a-f]+$/i.test(salt)) {
			return false;
		}
		const expected = crypto
			.pbkdf2Sync(password, `${salt}:${secret}`, iterations, PBKDF2_KEY_LENGTH, PBKDF2_DIGEST)
			.toString('hex');
		return equalHex(expected, parts[3]);
	}
	if (/^[0-9a-f]{128}$/i.test(stored)) {
		const expected = crypto
			.pbkdf2Sync(password, secret, LEGACY_ITERATIONS, PBKDF2_KEY_LENGTH, PBKDF2_DIGEST)
			.toString('hex');
		return equalHex(expected, stored);
	}
	return equalText(stored, password);
}
