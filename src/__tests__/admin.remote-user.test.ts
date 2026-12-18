import { ADMIN_ROW, adminHeader, makeRequest, setupRouter, type AdminRouter, type MockStore } from './helpers/admin';

/**
 * 管理 REST API：宿主认证层身份（req.remote_user）优先分支。
 *
 * Bearer token 由 @verdaccio/auth 校验后写入 req.remote_user，插件据此查库确认
 * 本地账号与角色；该身份存在时不再回落到 Basic Auth（router.ts checkAdmin 来源 1）。
 */
describe('管理 REST API：宿主认证身份（remote_user）', () => {
	let store: MockStore;
	let router: AdminRouter;

	beforeEach(() => {
		jest.clearAllMocks();
		const ctx = setupRouter();
		store = ctx.store;
		router = ctx.router;
	});

	test('remote_user 为 admin → 直接放行，无需 Basic 头', () => {
		store.findByUsername.mockReturnValue(ADMIN_ROW);
		store.listUsers.mockReturnValue([]);
		const res = router.handle(makeRequest('GET', '/api/users', { remoteUser: { name: 'root' } }));
		expect(res.status).toBe(200);
		expect(store.findByCredentials).not.toHaveBeenCalled();
		expect(store.listUsers).toHaveBeenCalled();
	});

	test('remote_user 为 root → 放行', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, role: 'root' });
		store.listUsers.mockReturnValue([]);
		const res = router.handle(makeRequest('GET', '/api/users', { remoteUser: { name: 'root' } }));
		expect(res.status).toBe(200);
	});

	test('remote_user 角色不足 → 403 forbidden_role', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, role: 'user' });
		const res = router.handle(makeRequest('GET', '/api/users', { remoteUser: { name: 'alice' } }));
		expect(res.status).toBe(403);
		expect((res.body as { error: { code: string } }).error.code).toBe('forbidden_role');
	});

	test('remote_user 已被禁用 → 403 account_disabled（不回落 Basic）', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, disabled_at: '2026-01-01T00:00:00.000Z' });
		const res = router.handle(
			makeRequest('GET', '/api/users', {
				remoteUser: { name: 'root' },
				authorization: adminHeader(),
			}),
		);
		expect(res.status).toBe(403);
		expect((res.body as { error: { code: string } }).error.code).toBe('account_disabled');
		expect(store.listUsers).not.toHaveBeenCalled();
	});

	test('remote_user 在本地无账号 → 401 unauthorized（不区分对待）', () => {
		store.findByUsername.mockReturnValue(null);
		const res = router.handle(makeRequest('GET', '/api/users', { remoteUser: { name: 'ghost' } }));
		expect(res.status).toBe(401);
		expect((res.body as { error: { code: string } }).error.code).toBe('unauthorized');
	});

	test('remote_user 查库抛错 → 500 generic 并记日志', () => {
		store.findByUsername.mockImplementation(() => {
			throw new Error('db down');
		});
		const res = router.handle(makeRequest('GET', '/api/users', { remoteUser: { name: 'root' } }));
		expect(res.status).toBe(500);
		expect((res.body as { error: { code: string } }).error.code).toBe('generic');
		expect(store.findByUsername).toHaveBeenCalledWith('root');
	});

	test('remote_user.name 非字符串 → 回落 Basic Auth 分支', () => {
		store.findByCredentials.mockReturnValue(ADMIN_ROW);
		store.listUsers.mockReturnValue([]);
		const res = router.handle(
			makeRequest('GET', '/api/users', {
				remoteUser: { name: 42 } as any,
				authorization: adminHeader(),
			}),
		);
		expect(res.status).toBe(200);
		expect(store.findByCredentials).toHaveBeenCalledWith('root', 'pw', '');
	});
});
