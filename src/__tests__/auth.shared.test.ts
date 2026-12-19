import { parseStoredTime, resolveAccountBlock } from '../auth/shared';
import type { UserRow } from '../db';

/**
 * 账号门禁的共享时间口径：库内时间文本必须按 UTC 解释，否则过期判定会整体偏移一个时区。
 */
describe('parseStoredTime', () => {
	test('无时区标记的 SQLite 文本按 UTC 解析（不随宿主机时区漂移）', () => {
		expect(parseStoredTime('2026-12-20 02:00:00')).toBe(Date.UTC(2026, 11, 20, 2, 0, 0));
	});

	test('带 T 的 ISO 文本原样解析', () => {
		expect(parseStoredTime('2026-12-20T02:00:00.000Z')).toBe(Date.UTC(2026, 11, 20, 2, 0, 0));
	});

	test('无法解析的文本返回 NaN', () => {
		expect(Number.isNaN(parseStoredTime('not-a-time'))).toBe(true);
	});
});

function record(overrides: Partial<UserRow> = {}): UserRow {
	return {
		id: 1,
		username: 'alice',
		password: 'hash',
		role: 'user',
		disabled_at: null,
		password_changed_at: '2026-12-20 02:00:00',
		created_at: '2026-12-20 02:00:00',
		updated_at: '2026-12-20 02:00:00',
		...overrides,
	} as UserRow;
}

describe('resolveAccountBlock', () => {
	const now = Date.UTC(2026, 11, 20, 2, 0, 0);

	test('未禁用且口令未过期 → 放行', () => {
		expect(resolveAccountBlock(record(), 30, now)).toBeNull();
	});

	test('禁用优先于过期', () => {
		const old = record({ disabled_at: '2026-12-01 00:00:00', password_changed_at: '2020-01-01 00:00:00' });
		expect(resolveAccountBlock(old, 30, now)).toBe('disabled');
	});

	test('超过有效期判为过期', () => {
		expect(resolveAccountBlock(record({ password_changed_at: '2026-11-01 00:00:00' }), 30, now)).toBe('expired');
	});

	test('max_age=0 时不做过期判定', () => {
		expect(resolveAccountBlock(record({ password_changed_at: '2020-01-01 00:00:00' }), 0, now)).toBeNull();
	});

	test('时间文本不可解析时按「不过期」处理', () => {
		expect(resolveAccountBlock(record({ password_changed_at: 'garbage' }), 30, now)).toBeNull();
	});
});
