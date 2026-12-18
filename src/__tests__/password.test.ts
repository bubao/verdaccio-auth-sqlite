import * as crypto from 'node:crypto';
import { DEFAULT_PBKDF2_ITERATIONS, hashPassword, verifyPassword, checkPassword } from '../password';

/**
 * 口令哈希与强度策略的单元测试。
 * 策略校验返回结构化 issues（文案由 i18n 层渲染）。
 */
describe('hashPassword', () => {
	test('输出 v1$<迭代>$<盐>$<摘要>；secret 缺省或为空也加随机盐', () => {
		const h = hashPassword('pw');
		expect(h).toMatch(new RegExp(`^v1\\$${DEFAULT_PBKDF2_ITERATIONS}\\$[0-9a-f]{32}\\$[0-9a-f]{128}$`));
		expect(verifyPassword(h, 'pw')).toBe(true);
		expect(verifyPassword(h, 'bad')).toBe(false);
		const empty = hashPassword('pw', '');
		expect(empty).toMatch(/^v1\$/);
	});

	test('同一口令两次哈希使用不同随机盐', () => {
		expect(hashPassword('pw', 'salt')).not.toBe(hashPassword('pw', 'salt'));
	});

	test('secret 作为 pepper 参与 KDF，更换后无法校验', () => {
		const h = hashPassword('pw', 'salt');
		expect(verifyPassword(h, 'pw', 'salt')).toBe(true);
		expect(verifyPassword(h, 'pw', 'other')).toBe(false);
	});

	test('迭代数可配置并写入记录', () => {
		const h = hashPassword('pw', 'salt', 1);
		expect(h.startsWith('v1$1$')).toBe(true);
		expect(verifyPassword(h, 'pw', 'salt')).toBe(true);
	});
});

describe('verifyPassword 历史形态兼容', () => {
	test('旧版裸 hex（全局 secret PBKDF2）仍可校验', () => {
		const legacy = crypto.pbkdf2Sync('pw', 'old-secret', 10000, 64, 'sha512').toString('hex');
		expect(verifyPassword(legacy, 'pw', 'old-secret')).toBe(true);
		expect(verifyPassword(legacy, 'pw', 'wrong')).toBe(false);
		expect(verifyPassword(legacy, 'other', 'old-secret')).toBe(false);
	});

	test('更早期明文存储走常量时间比对', () => {
		expect(verifyPassword('plain', 'plain')).toBe(true);
		expect(verifyPassword('plain', 'other')).toBe(false);
	});

	test('空串记录永不通过', () => {
		expect(verifyPassword('', '')).toBe(false);
		expect(verifyPassword('', 'x')).toBe(false);
	});

	test.each([
		['段数不足', 'v1$10000$abcd'],
		['迭代数非数字', `v1$x$${'a'.repeat(32)}$${'b'.repeat(128)}`],
		['迭代数为 0', `v1$0$${'a'.repeat(32)}$${'b'.repeat(128)}`],
		['盐非十六进制', `v1$10000$${'z'.repeat(32)}$${'b'.repeat(128)}`],
		['摘要长度异常', `v1$10000$${'a'.repeat(32)}$${'b'.repeat(10)}`],
	])('畸形 v1 记录（%s）一律拒绝', (_label, stored) => {
		expect(verifyPassword(stored, 'pw', 'salt')).toBe(false);
	});
});

describe('checkPassword', () => {
	test('空策略直接通过', () => {
		expect(checkPassword('', {})).toEqual({ ok: true });
		expect(checkPassword('x', { minLength: undefined })).toEqual({ ok: true });
	});

	test('minLength 生效并给出目标长度', () => {
		expect(checkPassword('abcde', { minLength: 8 })).toEqual({
			ok: false,
			issues: [{ code: 'min_length', expected: 8 }],
		});
		expect(checkPassword('abcdefg', { minLength: 7 })).toEqual({ ok: true });
	});

	test('requireMixedCase 生效', () => {
		expect(checkPassword('ABCDEFG1', { requireMixedCase: true })).toEqual({
			ok: false,
			issues: [{ code: 'mixed_case' }],
		});
		expect(checkPassword('Abcdefg', { requireMixedCase: true })).toEqual({ ok: true });
	});

	test('requireNumber 生效', () => {
		expect(checkPassword('Abcdefg', { requireNumber: true })).toEqual({
			ok: false,
			issues: [{ code: 'number' }],
		});
		expect(checkPassword('Abcdef1', { requireNumber: true })).toEqual({ ok: true });
	});

	test('多项策略同时不满足时汇总全部未通过项', () => {
		const result = checkPassword('abc', { minLength: 8, requireMixedCase: true, requireNumber: true });
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.issues).toHaveLength(3);
		}
	});
});
