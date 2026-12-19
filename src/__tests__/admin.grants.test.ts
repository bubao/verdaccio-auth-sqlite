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
 * 管理 REST API：包授权与邀请码端点。
 */
describe('管理 REST API：包授权', () => {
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

	test('GET /api/grants 不带过滤条件', () => {
		store.listPackageGrants.mockReturnValue([]);
		const res = router.handle(api('GET', '/api/grants'));
		expect(res.status).toBe(200);
		expect(store.listPackageGrants).toHaveBeenCalledWith(undefined);
	});

	test('GET /api/grants?package=pkg 按包过滤', () => {
		store.listPackageGrants.mockReturnValue([]);
		const res = router.handle(
			makeRequest('GET', '/api/grants', { query: { package: 'pkg' }, authorization: adminHeader() }),
		);
		expect(res.status).toBe(200);
		expect(store.listPackageGrants).toHaveBeenCalledWith('pkg');
	});

	test.each([
		['请求体非法', null],
		['缺少 package', { target: 'user:alice' }],
		['缺少 target', { package: 'pkg' }],
	])('PUT /api/grants %s → 400', (_label, body) => {
		const res = router.handle(api('PUT', '/api/grants', body));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe(
			body === null ? 'invalid_body' : 'missing_field',
		);
	});

	test.each([['bogus'], ['user:'], ['group:']])('PUT /api/grants 目标 %s 非法 → 400 target_invalid', (target) => {
		const res = router.handle(api('PUT', '/api/grants', { package: 'pkg', target }));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('target_invalid');
	});

	test('PUT /api/grants 用户不存在 → 404', () => {
		store.findByUsername.mockReturnValue(null);
		const res = router.handle(api('PUT', '/api/grants', { package: 'pkg', target: 'user:ghost' }));
		expect(res.status).toBe(404);
		expect((res.body as { error: { code: string } }).error.code).toBe('not_found');
	});

	test('PUT /api/grants 分组不存在 → 404', () => {
		store.findGroupByName.mockReturnValue(null);
		const res = router.handle(api('PUT', '/api/grants', { package: 'pkg', target: 'group:ghost' }));
		expect(res.status).toBe(404);
	});

	test('PUT /api/grants 授予用户', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'alice' });
		store.registerPackage.mockReturnValue(5);
		const res = router.handle(api('PUT', '/api/grants', { package: 'pkg', target: 'user:alice' }));
		expect(res.status).toBe(200);
		expect(store.registerPackage).toHaveBeenCalledWith('pkg');
		expect(store.grantPackageToUser).toHaveBeenCalledWith(5, 2);
		expect(audit).toHaveBeenCalledWith('admin.grant.added', {
			packageName: 'pkg',
			detail: { target: 'user:alice' },
		});
	});

	test('PUT /api/grants 授予分组', () => {
		store.findGroupByName.mockReturnValue({ id: 3, name: 'team-a' });
		store.registerPackage.mockReturnValue(5);
		const res = router.handle(api('PUT', '/api/grants', { package: 'pkg', target: 'group:team-a' }));
		expect(res.status).toBe(200);
		expect(store.grantPackageToGroup).toHaveBeenCalledWith(5, 3);
	});

	test('PUT /api/grants 并发重复授权撞唯一索引 → 409', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'alice' });
		store.registerPackage.mockReturnValue(5);
		store.grantPackageToUser.mockImplementation(() => {
			throw new Error('UNIQUE constraint failed: packages_access.package_id');
		});
		const res = router.handle(api('PUT', '/api/grants', { package: 'pkg', target: 'user:alice' }));
		expect(res.status).toBe(409);
		expect((res.body as { error: { code: string } }).error.code).toBe('conflict');
	});

	test('PUT /api/grants 存储层抛非约束错误 → 上抛由 runHandler 兜底为 500', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'alice' });
		store.registerPackage.mockReturnValue(5);
		store.grantPackageToUser.mockImplementation(() => {
			throw new Error('disk I/O error');
		});
		const res = router.handle(api('PUT', '/api/grants', { package: 'pkg', target: 'user:alice' }));
		expect(res.status).toBe(500);
		expect((res.body as { error: { code: string } }).error.code).toBe('generic');
		expect(logger.error).toHaveBeenCalledWith(
			expect.objectContaining({ err: expect.any(Error), path: '/api/grants' }),
			expect.any(String),
		);
	});

	test.each([
		['请求体非法', null],
		['缺少 package', { target: 'user:alice' }],
		['缺少 target', { package: 'pkg' }],
	])('DELETE /api/grants %s → 400', (_label, body) => {
		const res = router.handle(api('DELETE', '/api/grants', body));
		expect(res.status).toBe(400);
	});

	test('DELETE /api/grants 目标格式非法 → 400', () => {
		const res = router.handle(api('DELETE', '/api/grants', { package: 'pkg', target: 'bogus' }));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('target_invalid');
	});

	test('DELETE /api/grants 用户不存在 → 404', () => {
		store.findByUsername.mockReturnValue(null);
		const res = router.handle(api('DELETE', '/api/grants', { package: 'pkg', target: 'user:ghost' }));
		expect(res.status).toBe(404);
	});

	test('DELETE /api/grants 分组不存在 → 404', () => {
		store.findGroupByName.mockReturnValue(null);
		const res = router.handle(api('DELETE', '/api/grants', { package: 'pkg', target: 'group:ghost' }));
		expect(res.status).toBe(404);
	});

	test('DELETE /api/grants 包未登记 → 404', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'alice' });
		store.findPackageByName.mockReturnValue(null);
		const res = router.handle(api('DELETE', '/api/grants', { package: 'pkg', target: 'user:alice' }));
		expect(res.status).toBe(404);
	});

	test('DELETE /api/grants 撤销用户授权', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'alice' });
		store.findPackageByName.mockReturnValue({ id: 5 });
		const res = router.handle(api('DELETE', '/api/grants', { package: 'pkg', target: 'user:alice' }));
		expect(res.status).toBe(200);
		expect(store.revokePackageFromUser).toHaveBeenCalledWith(5, 2);
		expect(audit).toHaveBeenCalledWith('admin.grant.revoked', {
			packageName: 'pkg',
			detail: { target: 'user:alice' },
		});
	});

	test('DELETE /api/grants 撤销分组授权', () => {
		store.findGroupByName.mockReturnValue({ id: 3, name: 'team-a' });
		store.findPackageByName.mockReturnValue({ id: 5 });
		const res = router.handle(api('DELETE', '/api/grants', { package: 'pkg', target: 'group:team-a' }));
		expect(res.status).toBe(200);
		expect(store.revokePackageFromGroup).toHaveBeenCalledWith(5, 3);
	});
});

describe('管理 REST API：邀请码', () => {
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

	test('GET /api/invites 返回列表', () => {
		store.listInvites.mockReturnValue([{ code: 'abc' }]);
		const res = router.handle(api('GET', '/api/invites'));
		expect(res.status).toBe(200);
		expect(res.body).toEqual([{ code: 'abc' }]);
	});

	test('POST /api/invites 最小请求体（永久有效、无备注）', () => {
		store.createInvite.mockReturnValue({ code: 'c', used_at: null });
		const res = router.handle(api('POST', '/api/invites', {}));
		expect(res.status).toBe(201);
		expect(store.createInvite).toHaveBeenCalledWith(expect.any(String), 1, {
			note: undefined,
			expiresAt: undefined,
		});
		expect(audit).toHaveBeenCalledWith('admin.invite.created', { detail: { code: 'c' } });
	});

	test('POST /api/invites 带备注与有效天数', () => {
		store.createInvite.mockReturnValue({ code: 'c', used_at: null });
		const before = Date.now();
		const res = router.handle(api('POST', '/api/invites', { note: 'for bob', expires_in: 30 }));
		expect(res.status).toBe(201);
		const [, , options] = store.createInvite.mock.calls[0];
		expect(options.note).toBe('for bob');
		expect(options.expiresAt).toBeInstanceOf(Date);
		expect((options.expiresAt as Date).getTime()).toBeGreaterThanOrEqual(before + 30 * 86_400_000 - 1000);
	});

	test.each([
		['字符串', '5'],
		['零', 0],
		['负数', -1],
		['Infinity', Infinity],
	])('POST /api/invites expires_in=%s → 400', (_label, value) => {
		const res = router.handle(api('POST', '/api/invites', { expires_in: value }));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('expires_invalid');
	});

	test('POST /api/invites 请求体非法 → 400 invalid_body', () => {
		const res = router.handle(api('POST', '/api/invites', null));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('invalid_body');
	});

	test('DELETE /api/invites/:code 撤销', () => {
		store.revokeInvite.mockReturnValue(true);
		const res = router.handle(api('DELETE', '/api/invites/abc'));
		expect(res.status).toBe(200);
		expect(audit).toHaveBeenCalledWith('admin.invite.revoked', { detail: { code: 'abc' } });
	});

	test('DELETE /api/invites/:code 不存在 → 404', () => {
		store.revokeInvite.mockReturnValue(false);
		const res = router.handle(api('DELETE', '/api/invites/ghost'));
		expect(res.status).toBe(404);
	});
});
