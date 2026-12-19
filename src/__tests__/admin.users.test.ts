import type { AdminRouterDeps } from '../admin/router';
import { verifyPassword } from '../password';
import { ADMIN_ROW, api, logger, setupRouter, type AdminRouter, type MockStore } from './helpers/admin';

/**
 * 管理 REST API：用户端点（列表 / 新建 / 重置口令 / 角色调整 / 删除保护）。
 */
describe('管理 REST API：用户', () => {
	let store: MockStore;
	let audit: jest.Mock;
	let deps: AdminRouterDeps;
	let router: AdminRouter;

	beforeEach(() => {
		jest.clearAllMocks();
		const ctx = setupRouter();
		store = ctx.store;
		audit = ctx.audit;
		deps = ctx.deps;
		router = ctx.router;
	});

	test('GET /api/users 返回列表', () => {
		store.listUsers.mockReturnValue([{ id: 1, username: 'root', role: 'admin' }]);
		const res = router.handle(api('GET', '/api/users'));
		expect(res.status).toBe(200);
		expect(res.body).toEqual([{ id: 1, username: 'root', role: 'admin' }]);
	});

	test.each([
		['null', null],
		['数组', []],
		['字符串', 'x'],
	])('POST /api/users 请求体为 %s → 400 invalid_body', (_label, body) => {
		const res = router.handle(api('POST', '/api/users', body));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('invalid_body');
	});

	test('POST /api/users 缺 username → 400 missing_field', () => {
		const res = router.handle(api('POST', '/api/users', { password: 'pw' }));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('missing_field');
		expect((res.body as { error: { message: string } }).error.message).toContain('username');
	});

	test('POST /api/users username 为空串 → 400 missing_field', () => {
		const res = router.handle(api('POST', '/api/users', { username: '', password: 'pw' }));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('missing_field');
	});

	test('POST /api/users 缺 password → 400 missing_field', () => {
		const res = router.handle(api('POST', '/api/users', { username: 'alice' }));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('missing_field');
	});

	test('POST /api/users 省略 role 时默认 user，且响应不回传口令哈希', () => {
		store.createUser.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'alice', role: 'user', password: 'hash' });
		const res = router.handle(api('POST', '/api/users', { username: 'alice', password: 'pw' }));
		expect(res.status).toBe(201);
		expect(store.createUser).toHaveBeenCalledWith({
			username: 'alice',
			password: expect.stringMatching(/^v1\$/),
			role: 'user',
		});
		const storedHash = (store.createUser.mock.calls[0][0] as { password: string }).password;
		expect(verifyPassword(storedHash, 'pw')).toBe(true);
		expect(audit).toHaveBeenCalledWith('admin.user.created', { username: 'alice', detail: { role: 'user' } });
		expect(res.body).toEqual({ id: 2, username: 'alice', role: 'user', created_at: '', disabled_at: null });
		expect(res.body).not.toHaveProperty('password');
	});

	test('POST /api/users 回传 disabled_at（含已禁用的时间戳）', () => {
		store.createUser.mockReturnValue({
			...ADMIN_ROW,
			id: 3,
			username: 'bob',
			role: 'user',
			disabled_at: '2026-12-19 08:00:00',
		});
		const res = router.handle(api('POST', '/api/users', { username: 'bob', password: 'pw' }));
		expect(res.status).toBe(201);
		expect(res.body).toMatchObject({ id: 3, username: 'bob', disabled_at: '2026-12-19 08:00:00' });
	});

	test.each([
		['admin', 'admin'],
		['user', 'user'],
	])('POST /api/users 指定 role=%s', (input, expected) => {
		store.createUser.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'alice', role: expected });
		const res = router.handle(api('POST', '/api/users', { username: 'alice', password: 'pw', role: input }));
		expect(res.status).toBe(201);
		expect(store.createUser).toHaveBeenCalledWith({
			username: 'alice',
			password: expect.stringMatching(/^v1\$/),
			role: expected,
		});
	});

	test('POST /api/users role 非法值 → 400 invalid_field', () => {
		const res = router.handle(api('POST', '/api/users', { username: 'alice', password: 'pw', role: 'super' }));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('invalid_field');
		expect((res.body as { error: { message: string } }).error.message).toContain('role');
	});

	test('POST /api/users role 非字符串 → 400 invalid_field', () => {
		const res = router.handle(api('POST', '/api/users', { username: 'alice', password: 'pw', role: 123 }));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('invalid_field');
	});

	test('POST /api/users 弱口令被策略拒绝（含多项原因）', () => {
		deps.passwordPolicy = { minLength: 8, requireMixedCase: true, requireNumber: true };
		const res = router.handle(api('POST', '/api/users', { username: 'alice', password: 'short' }));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('policy');
		const message = (res.body as { error: { message: string } }).error.message;
		expect(message).toContain('长度至少 8');
		expect(message).toContain('大写和小写');
		expect(message).toContain('数字');
	});

	test('POST /api/users 用户名冲突 → 409 conflict', () => {
		store.findByUsername.mockReturnValue(ADMIN_ROW);
		const res = router.handle(api('POST', '/api/users', { username: 'root', password: 'pw' }));
		expect(res.status).toBe(409);
		expect((res.body as { error: { code: string } }).error.code).toBe('conflict');
		expect(store.createUser).not.toHaveBeenCalled();
	});

	test('POST /api/users 并发撞唯一索引（先查后写漏网）→ 409', () => {
		store.findByUsername.mockReturnValue(null);
		store.createUser.mockImplementation(() => {
			throw new Error('UNIQUE constraint failed: users.username');
		});
		const res = router.handle(api('POST', '/api/users', { username: 'alice', password: 'pw' }));
		expect(res.status).toBe(409);
		expect((res.body as { error: { code: string } }).error.code).toBe('conflict');
	});

	test('POST /api/users 数据层异常 → 500 generic', () => {
		store.createUser.mockImplementation(() => {
			throw new Error('disk full');
		});
		const res = router.handle(api('POST', '/api/users', { username: 'alice', password: 'pw' }));
		expect(res.status).toBe(500);
		expect((res.body as { error: { code: string } }).error.code).toBe('generic');
		expect(logger.error).toHaveBeenCalled();
	});

	test('POST /api/users/:username/password 重置口令', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 7, username: 'alice' });
		const res = router.handle(api('POST', '/api/users/alice/password', { password: 'new-pw' }));
		expect(res.status).toBe(200);
		expect(store.updatePassword).toHaveBeenCalledWith(7, expect.stringMatching(/^v1\$/));
		expect(audit).toHaveBeenCalledWith('admin.password.reset', { username: 'alice' });
	});

	test.each([
		['请求体非法', null],
		['缺少 password', {}],
	])('POST /api/users/:username/password %s → 400', (_label, body) => {
		const res = router.handle(api('POST', '/api/users/alice/password', body));
		expect(res.status).toBe(400);
	});

	test('POST /api/users/:username/password 用户不存在 → 404', () => {
		store.findByUsername.mockReturnValue(null);
		const res = router.handle(api('POST', '/api/users/ghost/password', { password: 'new-pw' }));
		expect(res.status).toBe(404);
		expect((res.body as { error: { code: string } }).error.code).toBe('not_found');
	});

	test('POST /api/users/:username/password 弱口令 → 400 policy', () => {
		deps.passwordPolicy = { minLength: 8 };
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 7, username: 'alice' });
		const res = router.handle(api('POST', '/api/users/alice/password', { password: 'short' }));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('policy');
	});

	test('POST /api/users/:username/role 调整角色', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'bob', role: 'user' });
		const res = router.handle(api('POST', '/api/users/bob/role', { role: 'admin' }));
		expect(res.status).toBe(200);
		expect(store.updateRole).toHaveBeenCalledWith(2, 'admin');
		expect(audit).toHaveBeenCalledWith('admin.role.updated', { username: 'bob', detail: { role: 'admin' } });
	});

	test.each([
		['请求体非法', null],
		['缺少 role', {}],
		['非法 role', { role: 'super' }],
	])('POST /api/users/:username/role %s → 400', (_label, body) => {
		const res = router.handle(api('POST', '/api/users/bob/role', body));
		expect(res.status).toBe(400);
	});

	test('POST /api/users/:username/role 用户不存在 → 404', () => {
		store.findByUsername.mockReturnValue(null);
		const res = router.handle(api('POST', '/api/users/ghost/role', { role: 'admin' }));
		expect(res.status).toBe(404);
	});

	test('降级唯一管理员 → 400 last_admin', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, username: 'root', role: 'admin' });
		store.isLastEnabledAdmin.mockReturnValue(true);
		const res = router.handle(api('POST', '/api/users/root/role', { role: 'user' }));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('last_admin');
	});

	test('存在多名管理员时可降级', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, username: 'root', role: 'admin' });
		store.isLastEnabledAdmin.mockReturnValue(false);
		const res = router.handle(api('POST', '/api/users/root/role', { role: 'user' }));
		expect(res.status).toBe(200);
		expect(store.updateRole).toHaveBeenCalledWith(1, 'user');
	});

	test('降级唯一 root 管理员同样被拦（root 是管理员别名）', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, username: 'root', role: 'root' });
		store.isLastEnabledAdmin.mockReturnValue(true);
		const res = router.handle(api('POST', '/api/users/root/role', { role: 'user' }));
		expect(res.status).toBe(400);
		expect(store.isLastEnabledAdmin).toHaveBeenCalledWith(expect.objectContaining({ role: 'root' }));
	});

	test('已禁用的管理员降级放行（不再占用「最后一名」名额）', () => {
		store.findByUsername.mockReturnValue({
			...ADMIN_ROW,
			username: 'root',
			role: 'admin',
			disabled_at: '2026-01-01T00:00:00.000Z',
		});
		store.isLastEnabledAdmin.mockReturnValue(false);
		const res = router.handle(api('POST', '/api/users/root/role', { role: 'user' }));
		expect(res.status).toBe(200);
	});

	test('已是目标角色（admin → admin）直接成功', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, username: 'root', role: 'admin' });
		const res = router.handle(api('POST', '/api/users/root/role', { role: 'admin' }));
		expect(res.status).toBe(200);
		expect(store.isLastEnabledAdmin).not.toHaveBeenCalled();
	});

	test('普通用户改为 user（无变化）直接成功', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'bob', role: 'user' });
		const res = router.handle(api('POST', '/api/users/bob/role', { role: 'user' }));
		expect(res.status).toBe(200);
	});

	test('DELETE /api/users/:username 删除普通用户', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'bob', role: 'user' });
		store.ownedGroupCount.mockReturnValue(0);
		const res = router.handle(api('DELETE', '/api/users/bob'));
		expect(res.status).toBe(200);
		expect(store.deleteUserCascade).toHaveBeenCalledWith(2);
		expect(audit).toHaveBeenCalledWith('admin.user.deleted', { username: 'bob' });
	});

	test('DELETE /api/users/:username 用户不存在 → 404', () => {
		store.findByUsername.mockReturnValue(null);
		const res = router.handle(api('DELETE', '/api/users/ghost'));
		expect(res.status).toBe(404);
	});

	test('DELETE /api/users/:username 唯一管理员 → 400 last_admin', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, username: 'root', role: 'admin' });
		store.isLastEnabledAdmin.mockReturnValue(true);
		const res = router.handle(api('DELETE', '/api/users/root'));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('last_admin');
		expect(store.deleteUserCascade).not.toHaveBeenCalled();
	});

	test('DELETE /api/users/:username 唯一 root 管理员同样被拦', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, username: 'root', role: 'root' });
		store.isLastEnabledAdmin.mockReturnValue(true);
		const res = router.handle(api('DELETE', '/api/users/root'));
		expect(res.status).toBe(400);
		expect(store.isLastEnabledAdmin).toHaveBeenCalledWith(expect.objectContaining({ role: 'root' }));
	});

	test('DELETE /api/users/:username 拥有分组 → 400 owns_groups', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'bob', role: 'user' });
		store.ownedGroupCount.mockReturnValue(2);
		const res = router.handle(api('DELETE', '/api/users/bob'));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('owns_groups');
		expect((res.body as { error: { message: string } }).error.message).toContain('2');
	});

	test('POST /api/users/:username/disable 禁用普通用户', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'bob', role: 'user' });
		const res = router.handle(api('POST', '/api/users/bob/disable'));
		expect(res.status).toBe(200);
		expect(store.setDisabled).toHaveBeenCalledWith(2, expect.any(String));
		const body = res.body as { username: string; disabled_at: string };
		expect(body.username).toBe('bob');
		expect(typeof body.disabled_at).toBe('string');
		expect(audit).toHaveBeenCalledWith('admin.user.disabled', { username: 'bob' });
	});

	test('POST /api/users/:username/disable 用户不存在 → 404', () => {
		store.findByUsername.mockReturnValue(null);
		const res = router.handle(api('POST', '/api/users/ghost/disable'));
		expect(res.status).toBe(404);
		expect((res.body as { error: { code: string } }).error.code).toBe('not_found');
		expect(store.setDisabled).not.toHaveBeenCalled();
	});

	test('POST /api/users/:username/disable 唯一启用中的管理员 → 400 last_admin_disable', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, username: 'root', role: 'admin' });
		store.isLastEnabledAdmin.mockReturnValue(true);
		const res = router.handle(api('POST', '/api/users/root/disable'));
		expect(res.status).toBe(400);
		expect((res.body as { error: { code: string } }).error.code).toBe('last_admin_disable');
		expect(store.setDisabled).not.toHaveBeenCalled();
		expect(audit).not.toHaveBeenCalledWith('admin.user.disabled', expect.anything());
	});

	test('存在多名启用中的管理员时可禁用其一', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, username: 'root', role: 'admin' });
		store.isLastEnabledAdmin.mockReturnValue(false);
		const res = router.handle(api('POST', '/api/users/root/disable'));
		expect(res.status).toBe(200);
		expect(store.setDisabled).toHaveBeenCalledWith(1, expect.any(String));
	});

	test('已禁用的账号重复禁用仍成功（幂等）', () => {
		store.findByUsername.mockReturnValue({
			...ADMIN_ROW,
			id: 2,
			username: 'bob',
			role: 'user',
			disabled_at: '2026-01-01T00:00:00.000Z',
		});
		const res = router.handle(api('POST', '/api/users/bob/disable'));
		expect(res.status).toBe(200);
		expect(store.setDisabled).toHaveBeenCalledWith(2, expect.any(String));
	});

	test('POST /api/users/:username/enable 恢复启用', () => {
		store.findByUsername.mockReturnValue({
			...ADMIN_ROW,
			id: 2,
			username: 'bob',
			role: 'user',
			disabled_at: '2026-01-01T00:00:00.000Z',
		});
		const res = router.handle(api('POST', '/api/users/bob/enable'));
		expect(res.status).toBe(200);
		expect(store.setDisabled).toHaveBeenCalledWith(2, null);
		expect(res.body).toEqual({ username: 'bob', disabled_at: null });
		expect(audit).toHaveBeenCalledWith('admin.user.enabled', { username: 'bob' });
	});

	test('POST /api/users/:username/enable 用户不存在 → 404', () => {
		store.findByUsername.mockReturnValue(null);
		const res = router.handle(api('POST', '/api/users/ghost/enable'));
		expect(res.status).toBe(404);
		expect(store.setDisabled).not.toHaveBeenCalled();
	});

	test('启用中的账号重复 enable 也成功（幂等）', () => {
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'bob', role: 'user' });
		const res = router.handle(api('POST', '/api/users/bob/enable'));
		expect(res.status).toBe(200);
		expect(store.setDisabled).toHaveBeenCalledWith(2, null);
	});

	test('checkAdmin：Basic 凭据对应账号已被禁用 → 403 account_disabled', () => {
		store.findByCredentials.mockReturnValue({ ...ADMIN_ROW, disabled_at: '2026-01-01T00:00:00.000Z' });
		const res = router.handle(api('GET', '/api/users'));
		expect(res.status).toBe(403);
		expect((res.body as { error: { code: string } }).error.code).toBe('account_disabled');
	});

	test('checkAdmin：Basic 用户名不存在 → 401，且不写失败计数', () => {
		store.findByUsername.mockReturnValue(null);
		store.findByCredentials.mockReturnValue(null);
		const res = router.handle(api('GET', '/api/users'));
		expect(res.status).toBe(401);
		// 不存在的用户名不做等成本假校验以外的任何查询；更不能写入失败数（避免用户名枚举）
		expect(store.getLoginAttempt).not.toHaveBeenCalled();
		expect(store.setLoginAttempt).not.toHaveBeenCalled();
	});

	test('checkAdmin：remote_user 身份口令过期 → 403 password_expired', () => {
		deps.passwordMaxAgeDays = 30;
		store.findByUsername.mockReturnValue({
			...ADMIN_ROW,
			password_changed_at: '2020-01-01 00:00:00',
		});
		const res = router.handle(api('GET', '/api/users', undefined, { remoteUser: { name: 'root', groups: [] } }));
		expect(res.status).toBe(403);
		expect((res.body as { error: { code: string } }).error.code).toBe('password_expired');
		expect(store.findByCredentials).not.toHaveBeenCalled();
	});

	test('checkAdmin：remote_user 身份处于锁定窗口 → 401', () => {
		store.findByUsername.mockReturnValue(ADMIN_ROW);
		store.getLoginAttempt.mockReturnValue({ username: 'root', fails: 5, locked_until: Date.now() + 60_000 });
		const res = router.handle(api('GET', '/api/users', undefined, { remoteUser: { name: 'root', groups: [] } }));
		expect(res.status).toBe(401);
	});

	test('checkAdmin：Basic 凭据验过但口令过期 → 403 password_expired', () => {
		deps.passwordMaxAgeDays = 30;
		store.findByCredentials.mockReturnValue({
			...ADMIN_ROW,
			password_changed_at: '2020-01-01 00:00:00',
		});
		const res = router.handle(api('GET', '/api/users'));
		expect(res.status).toBe(403);
		expect((res.body as { error: { code: string } }).error.code).toBe('password_expired');
	});

	test('checkAdmin：Basic 凭据验过但处于锁定窗口 → 401', () => {
		store.findByCredentials.mockReturnValue(ADMIN_ROW);
		store.getLoginAttempt.mockReturnValue({ username: 'root', fails: 5, locked_until: Date.now() + 60_000 });
		const res = router.handle(api('GET', '/api/users'));
		expect(res.status).toBe(401);
	});
});
