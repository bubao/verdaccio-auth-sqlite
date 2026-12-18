import {
	ADMIN_ROW,
	adminHeader,
	api,
	logger,
	makeRequest,
	setupRouter,
	type AdminRouter,
	type MockStore,
} from './helpers/admin';

/**
 * 管理 REST API：元信息、根页面与 Basic Auth 鉴权。
 */
describe('管理 REST API：元信息与页面', () => {
	let store: MockStore;
	let router: AdminRouter;

	beforeEach(() => {
		jest.clearAllMocks();
		const ctx = setupRouter();
		store = ctx.store;
		router = ctx.router;
	});

	test('GET /api/meta 匿名可读，返回当前语言文案与 locales', () => {
		const res = router.handle(makeRequest('GET', '/api/meta'));
		expect(res.status).toBe(200);
		const body = res.body as Record<string, unknown>;
		expect(body).toMatchObject({
			name: 'auth-sqlite',
			locale: 'zh-CN',
			locales: ['en-US', 'zh-CN'],
			allow_registration: true,
			login: true,
			actor: '',
		});
		// 公开端点只暴露当前语言，未认证者拿不到全量多语言文案
		const messages = body.messages as Record<string, string>;
		expect(messages['ui.title']).toBe('auth-sqlite 管理台');
	});

	test('GET /api/messages 需认证，返回全量多语言目录', () => {
		const anon = router.handle(makeRequest('GET', '/api/messages'));
		expect(anon.status).toBe(401);
		const res = router.handle(api('GET', '/api/messages'));
		expect(res.status).toBe(200);
		const catalog = res.body as Record<string, Record<string, string>>;
		expect(catalog['zh-CN']['ui.title']).toBe('auth-sqlite 管理台');
		expect(catalog['en-US']['ui.title']).toBe('auth-sqlite Admin');
	});

	test('POST /api/meta 方法不匹配 → 404', () => {
		const res = router.handle(makeRequest('POST', '/api/meta', { body: {}, authorization: adminHeader() }));
		expect(res.status).toBe(404);
		expect((res.body as { error: { code: string } }).error.code).toBe('not_found');
	});

	test.each([
		['无 Accept 头', undefined],
		['Accept 为 application/json', 'application/json'],
	])('根路径 %s → 404 JSON', (_label, accept) => {
		const res = router.handle(makeRequest('GET', '/', { accept }));
		expect(res.status).toBe(404);
		expect(res.contentType).toBeUndefined();
		expect((res.body as { error: { code: string } }).error.code).toBe('not_found');
	});

	test('根路径 + Accept: text/html → REST API 根占位提示页', () => {
		const res = router.handle(makeRequest('GET', '/', { accept: 'text/html,application/xhtml+xml' }));
		expect(res.status).toBe(200);
		expect(res.contentType).toBe('text/html; charset=utf-8');
		expect(res.text).toContain('<h1>auth-sqlite 管理台</h1>');
		expect(res.text).toContain('管理台入口：/admin-sqlite/');
		expect(res.text).toContain('REST API 已就绪：/admin-sqlite/api/*');
	});

	test('非根未知路径（即使 Accept HTML）→ 404', () => {
		const res = router.handle(makeRequest('GET', '/nope', { accept: 'text/html' }));
		expect(res.status).toBe(404);
		expect(res.text).toBeUndefined();
	});

	test('非法百分号编码的路径参数 → 视为不匹配并 404', () => {
		const res = router.handle(api('POST', '/api/users/%E0%A4%A/password', { password: 'pw' }));
		expect(res.status).toBe(404);
		expect(store.updatePassword).not.toHaveBeenCalled();
	});
});

describe('管理 REST API：Basic Auth 鉴权', () => {
	let store: MockStore;
	let router: AdminRouter;

	beforeEach(() => {
		jest.clearAllMocks();
		const ctx = setupRouter();
		store = ctx.store;
		router = ctx.router;
	});

	test('缺少 Authorization 头 → 401 且带 WWW-Authenticate', () => {
		const res = router.handle(makeRequest('GET', '/api/users'));
		expect(res.status).toBe(401);
		expect(res.headers).toEqual({ 'WWW-Authenticate': 'Basic realm="auth-sqlite-admin"' });
		expect((res.body as { error: { code: string } }).error.code).toBe('unauthorized');
	});

	test('非 Basic 方案（Bearer）→ 401', () => {
		const res = router.handle(makeRequest('GET', '/api/users', { authorization: 'Bearer token' }));
		expect(res.status).toBe(401);
	});

	test('Authorization 缺少空白分隔 → 401', () => {
		const res = router.handle(makeRequest('GET', '/api/users', { authorization: 'Basic' }));
		expect(res.status).toBe(401);
	});

	test('Basic 凭据用户名为空（:pass）→ 401', () => {
		const header = `Basic ${Buffer.from(':pass').toString('base64')}`;
		const res = router.handle(makeRequest('GET', '/api/users', { authorization: header }));
		expect(res.status).toBe(401);
	});

	test('Basic 凭据口令为空（user:）→ 401', () => {
		const header = `Basic ${Buffer.from('root:').toString('base64')}`;
		const res = router.handle(makeRequest('GET', '/api/users', { authorization: header }));
		expect(res.status).toBe(401);
	});

	test('查库异常 → 500 并记录日志', () => {
		store.findByCredentials.mockImplementation(() => {
			throw new Error('connection lost');
		});
		const res = router.handle(api('GET', '/api/users'));
		expect(res.status).toBe(500);
		expect((res.body as { error: { code: string } }).error.code).toBe('generic');
		expect(logger.error).toHaveBeenCalled();
	});

	test('账号不存在 → 401', () => {
		store.findByCredentials.mockReturnValue(null);
		const res = router.handle(api('GET', '/api/users'));
		expect(res.status).toBe(401);
	});

	test('账号锁定中即使口令正确也 401，且不再查库', () => {
		store.getLoginAttempt.mockReturnValue({ username: 'root', fails: 5, locked_until: Date.now() + 60_000 });
		const res = router.handle(api('GET', '/api/users'));
		expect(res.status).toBe(401);
		expect(store.findByCredentials).not.toHaveBeenCalled();
		expect(logger.warn).toHaveBeenCalled();
	});

	test('角色为普通用户 → 403 forbidden_role', () => {
		store.findByCredentials.mockReturnValue({ ...ADMIN_ROW, role: 'user' });
		const res = router.handle(api('GET', '/api/users'));
		expect(res.status).toBe(403);
		expect((res.body as { error: { code: string } }).error.code).toBe('forbidden_role');
	});

	test.each([['admin'], ['root']])('角色 %s 放行', (role) => {
		store.findByCredentials.mockReturnValue({ ...ADMIN_ROW, role });
		store.listUsers.mockReturnValue([]);
		const res = router.handle(makeRequest('GET', '/api/users', { authorization: adminHeader() }));
		expect(res.status).toBe(200);
	});

	test('小写 basic 方案同样放行', () => {
		store.listUsers.mockReturnValue([]);
		const res = router.handle(
			makeRequest('GET', '/api/users', { authorization: `basic ${Buffer.from('root:pw').toString('base64')}` }),
		);
		expect(res.status).toBe(200);
	});
});
