import { adminHeader, api, makeRequest, setupRouter, type AdminRouter, type MockStore } from './helpers/admin';
import { AUDIT_QUERY_MAX_ROWS } from '../constants';

/**
 * 管理 REST API：审计查询 / 导出 / 清理与安全总览。
 */
describe('管理 REST API：审计与安全', () => {
	let store: MockStore;
	let audit: jest.Mock;
	let router: AdminRouter;

	beforeEach(() => {
		jest.clearAllMocks();
		const ctx = setupRouter();
		store = ctx.store;
		audit = ctx.audit;
		router = ctx.router;
	});

	test('GET /api/audit 默认 limit=50', () => {
		store.listAuditEvents.mockReturnValue([]);
		const res = router.handle(api('GET', '/api/audit'));
		expect(res.status).toBe(200);
		expect(store.listAuditEvents).toHaveBeenCalledWith(50);
	});

	test('GET /api/audit?limit=7 使用指定条数', () => {
		store.listAuditEvents.mockReturnValue([]);
		const res = router.handle(
			makeRequest('GET', '/api/audit', { query: { limit: '7' }, authorization: adminHeader() }),
		);
		expect(res.status).toBe(200);
		expect(store.listAuditEvents).toHaveBeenCalledWith(7);
	});

	test.each([['abc'], ['0'], ['-3'], ['']])('GET /api/audit?limit=%s → 400', (limit) => {
		const res = router.handle(makeRequest('GET', '/api/audit', { query: { limit }, authorization: adminHeader() }));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('limit_positive');
	});

	test('GET /api/audit limit 超上限时钳到上限（不报错）', () => {
		store.listAuditEvents.mockReturnValue([]);
		const res = router.handle(
			makeRequest('GET', '/api/audit', { query: { limit: '999999' }, authorization: adminHeader() }),
		);
		expect(res.status).toBe(200);
		expect(store.listAuditEvents).toHaveBeenCalledWith(AUDIT_QUERY_MAX_ROWS);
	});

	test('GET /api/audit/export 默认 JSON 导出', () => {
		const events = [{ id: 1, event: 'auth.success', username: null, package: null, detail: null, created_at: 'x' }];
		store.listRecentAuditEvents.mockReturnValue(events);
		const res = router.handle(api('GET', '/api/audit/export'));
		expect(res.status).toBe(200);
		expect(res.contentType).toBe('application/json; charset=utf-8');
		expect(res.headers).toEqual({ 'Content-Disposition': 'attachment; filename="audit.json"' });
		expect(JSON.parse(res.text as string)).toEqual(events);
	});

	test('GET /api/audit/export?format=csv 输出转义后的 CSV', () => {
		store.listRecentAuditEvents.mockReturnValue([
			{
				id: 1,
				event: 'auth.success',
				username: null,
				package: null,
				detail: '{"a":"b"}',
				created_at: '2024-01-01 00:00:00',
			},
			{
				id: 2,
				event: 'weird,"event"\rnext',
				username: 'bob',
				package: 'p,q',
				detail: null,
				created_at: '2024-01-02 00:00:00',
			},
		]);
		const res = router.handle(
			makeRequest('GET', '/api/audit/export', { query: { format: 'csv' }, authorization: adminHeader() }),
		);
		expect(res.status).toBe(200);
		expect(res.contentType).toBe('text/csv; charset=utf-8');
		expect(res.headers).toEqual({ 'Content-Disposition': 'attachment; filename="audit.csv"' });
		const lines = (res.text as string).split('\r\n');
		expect(lines[0]).toBe('id,event,username,package,detail,created_at');
		// null 单元格输出为空串；含引号的 detail 加引号并转义
		expect(lines[1]).toBe('1,auth.success,,,"{""a"":""b""}",2024-01-01 00:00:00');
		// 含逗号 / 引号 / 换行的单元格加引号并转义
		expect(lines[2]).toContain('"weird,""event""\rnext"');
		expect(lines[2]).toContain('"p,q"');
	});

	test('GET /api/audit/export 非法 format → 400', () => {
		const res = router.handle(
			makeRequest('GET', '/api/audit/export', { query: { format: 'xml' }, authorization: adminHeader() }),
		);
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('format_invalid');
	});

	test.each([['0'], ['abc']])('GET /api/audit/export?limit=%s → 400', (limit) => {
		const res = router.handle(
			makeRequest('GET', '/api/audit/export', { query: { limit }, authorization: adminHeader() }),
		);
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('limit_positive');
	});

	test('GET /api/audit/export limit 超上限时钳到上限后导出', () => {
		store.listRecentAuditEvents.mockReturnValue([
			{ id: 1, event: 'auth.success', username: null, package: null, detail: null, created_at: 'x' },
		]);
		const res = router.handle(
			makeRequest('GET', '/api/audit/export', { query: { limit: '999999' }, authorization: adminHeader() }),
		);
		expect(res.status).toBe(200);
		expect(store.listRecentAuditEvents).toHaveBeenCalledWith(AUDIT_QUERY_MAX_ROWS);
		expect(JSON.parse(res.text as string)).toHaveLength(1);
	});

	test('GET /api/audit/export 走 SQL 层截断查询（不再全表加载）', () => {
		store.listRecentAuditEvents.mockReturnValue([]);
		const res = router.handle(api('GET', '/api/audit/export'));
		expect(res.status).toBe(200);
		expect(store.listRecentAuditEvents).toHaveBeenCalledWith(AUDIT_QUERY_MAX_ROWS);
	});

	test('POST /api/audit/prune 清理早于截止日的事件', () => {
		store.deleteAuditEventsBefore.mockReturnValue(3);
		const res = router.handle(api('POST', '/api/audit/prune', { before: '2021-01-01' }));
		expect(res.status).toBe(200);
		expect(store.deleteAuditEventsBefore).toHaveBeenCalledWith('2021-01-01');
		expect(res.body).toEqual({ before: '2021-01-01', deleted: 3 });
		expect(audit).toHaveBeenCalledWith('admin.audit.pruned', { detail: { before: '2021-01-01', deleted: 3 } });
	});

	test.each([
		['请求体非法', null],
		['缺少 before', {}],
		['格式错误', { before: '2021/01/01' }],
		['月份越界', { before: '2021-13-01' }],
		['日期不存在（闰日错位）', { before: '2021-02-30' }],
	])('POST /api/audit/prune %s → 400', (_label, body) => {
		const res = router.handle(api('POST', '/api/audit/prune', body));
		expect(res.status).toBe(400);
	});

	test('GET /api/security 汇总数量与异常账号', () => {
		store.countUsers.mockReturnValue(5);
		store.countAdmins.mockReturnValue(2);
		store.lockedAccounts.mockReturnValue([{ username: 'bob', fails: 3, locked_until: null }]);
		const res = router.handle(api('GET', '/api/security'));
		expect(res.status).toBe(200);
		expect(res.body).toEqual({
			users: 5,
			admins: 2,
			locked: [{ username: 'bob', fails: 3, locked_until: null }],
		});
	});
});
