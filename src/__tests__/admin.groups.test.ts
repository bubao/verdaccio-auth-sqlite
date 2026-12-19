import { ADMIN_ROW, api, logger, setupRouter, type AdminRouter, type MockStore } from './helpers/admin';

/**
 * 管理 REST API：分组与成员端点。
 */
describe('管理 REST API：分组', () => {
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

	test('GET /api/groups 附带成员并归一化 disabled', () => {
		store.listGroups.mockReturnValue([
			{ id: 1, name: 'team-a', owner_id: 1, disabled: 1, created_at: '', updated_at: '' },
		]);
		store.groupMembers.mockReturnValue(['bob']);
		const res = router.handle(api('GET', '/api/groups'));
		expect(res.status).toBe(200);
		expect(res.body).toEqual([
			{ id: 1, name: 'team-a', owner_id: 1, disabled: true, created_at: '', updated_at: '', members: ['bob'] },
		]);
	});

	test('POST /api/groups 创建分组', () => {
		store.createGroup.mockReturnValue({ id: 3, name: 'team-b', owner_id: 1, disabled: 0 });
		const res = router.handle(api('POST', '/api/groups', { name: 'team-b' }));
		expect(res.status).toBe(201);
		expect(store.createGroup).toHaveBeenCalledWith('team-b', 1);
		expect(res.body).toMatchObject({ name: 'team-b', disabled: false, members: [] });
		expect(audit).toHaveBeenCalledWith('admin.group.created', {
			detail: { group: 'team-b', owner: 'root' },
		});
	});

	test.each([
		['请求体非法', null],
		['缺少 name', {}],
	])('POST /api/groups %s → 400', (_label, body) => {
		const res = router.handle(api('POST', '/api/groups', body));
		expect(res.status).toBe(400);
	});

	test('POST /api/groups 组名冲突 → 409', () => {
		store.findGroupByName.mockReturnValue({ id: 1, name: 'team-a' });
		const res = router.handle(api('POST', '/api/groups', { name: 'team-a' }));
		expect(res.status).toBe(409);
		expect((res.body as { error: { code: string } }).error.code).toBe('conflict');
	});

	test('POST /api/groups 并发撞唯一索引（先查后写漏网）→ 409', () => {
		store.findGroupByName.mockReturnValue(null);
		store.createGroup.mockImplementation(() => {
			throw new Error('UNIQUE constraint failed: groups.name');
		});
		const res = router.handle(api('POST', '/api/groups', { name: 'team-a' }));
		expect(res.status).toBe(409);
		expect((res.body as { error: { code: string } }).error.code).toBe('conflict');
	});

	test('POST /api/groups 存储层抛非约束错误 → 上抛由 runHandler 兜底为 500', () => {
		store.findGroupByName.mockReturnValue(null);
		store.createGroup.mockImplementation(() => {
			throw new Error('disk I/O error');
		});
		const res = router.handle(api('POST', '/api/groups', { name: 'team-a' }));
		expect(res.status).toBe(500);
		expect((res.body as { error: { code: string } }).error.code).toBe('generic');
		expect(logger.error).toHaveBeenCalledWith(
			expect.objectContaining({ err: expect.any(Error), path: '/api/groups' }),
			expect.any(String),
		);
	});

	test('PATCH /api/groups/:name 重命名', () => {
		store.findGroupByName.mockImplementation((name: string) =>
			name === 'team-a' ? { id: 1, name: 'team-a' } : null,
		);
		const res = router.handle(api('PATCH', '/api/groups/team-a', { name: 'team-b' }));
		expect(res.status).toBe(200);
		expect(store.renameGroup).toHaveBeenCalledWith(1, 'team-b');
		expect(audit).toHaveBeenCalledWith('admin.group.renamed', { detail: { from: 'team-a', to: 'team-b' } });
	});

	test('PATCH /api/groups/:name 并发改名撞唯一索引 → 409', () => {
		store.findGroupByName.mockImplementation((name: string) =>
			name === 'team-a' ? { id: 1, name: 'team-a' } : null,
		);
		store.renameGroup.mockImplementation(() => {
			throw new Error('UNIQUE constraint failed: groups.name');
		});
		const res = router.handle(api('PATCH', '/api/groups/team-a', { name: 'team-b' }));
		expect(res.status).toBe(409);
		expect((res.body as { error: { code: string } }).error.code).toBe('conflict');
	});

	test('PATCH /api/groups/:name 存储层抛非约束错误 → 上抛由 runHandler 兜底为 500', () => {
		store.findGroupByName.mockImplementation((name: string) =>
			name === 'team-a' ? { id: 1, name: 'team-a' } : null,
		);
		store.renameGroup.mockImplementation(() => {
			throw new Error('disk I/O error');
		});
		const res = router.handle(api('PATCH', '/api/groups/team-a', { name: 'team-b' }));
		expect(res.status).toBe(500);
		expect((res.body as { error: { code: string } }).error.code).toBe('generic');
		expect(logger.error).toHaveBeenCalledWith(
			expect.objectContaining({ err: expect.any(Error), path: '/api/groups/team-a' }),
			expect.any(String),
		);
	});

	test.each([
		['请求体非法', null],
		['缺少 name', {}],
	])('PATCH /api/groups/:name %s → 400', (_label, body) => {
		const res = router.handle(api('PATCH', '/api/groups/team-a', body));
		expect(res.status).toBe(400);
	});

	test('PATCH /api/groups/:name 分组不存在 → 404', () => {
		store.findGroupByName.mockReturnValue(null);
		const res = router.handle(api('PATCH', '/api/groups/ghost', { name: 'new' }));
		expect(res.status).toBe(404);
	});

	test('PATCH /api/groups/:name 新名被占用 → 409', () => {
		store.findGroupByName.mockImplementation((name: string) =>
			name === 'team-a' ? { id: 1, name: 'team-a' } : { id: 2, name: 'team-b' },
		);
		const res = router.handle(api('PATCH', '/api/groups/team-a', { name: 'team-b' }));
		expect(res.status).toBe(409);
	});

	test('PATCH /api/groups/:name 名称未变化时不做冲突检查', () => {
		store.findGroupByName.mockReturnValue({ id: 1, name: 'team-a' });
		const res = router.handle(api('PATCH', '/api/groups/team-a', { name: 'team-a' }));
		expect(res.status).toBe(200);
		expect(store.findGroupByName).toHaveBeenCalledTimes(1);
	});

	test('DELETE /api/groups/:name 删除分组', () => {
		store.findGroupByName.mockReturnValue({ id: 1, name: 'team-a' });
		const res = router.handle(api('DELETE', '/api/groups/team-a'));
		expect(res.status).toBe(200);
		expect(store.deleteGroupCascade).toHaveBeenCalledWith(1);
		expect(audit).toHaveBeenCalledWith('admin.group.deleted', { detail: { group: 'team-a' } });
	});

	test('DELETE /api/groups/:name 分组不存在 → 404', () => {
		store.findGroupByName.mockReturnValue(null);
		const res = router.handle(api('DELETE', '/api/groups/ghost'));
		expect(res.status).toBe(404);
	});

	test('POST /api/groups/:name/members 添加成员', () => {
		store.findGroupByName.mockReturnValue({ id: 1, name: 'team-a' });
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'bob' });
		const res = router.handle(api('POST', '/api/groups/team-a/members', { username: 'bob' }));
		expect(res.status).toBe(201);
		expect(store.addGroupMember).toHaveBeenCalledWith(1, 2);
		expect(audit).toHaveBeenCalledWith('admin.group.member_added', {
			username: 'bob',
			detail: { group: 'team-a' },
		});
	});

	test.each([
		['请求体非法', null],
		['缺少 username', {}],
	])('POST /api/groups/:name/members %s → 400', (_label, body) => {
		const res = router.handle(api('POST', '/api/groups/team-a/members', body));
		expect(res.status).toBe(400);
	});

	test('POST /api/groups/:name/members 分组不存在 → 404', () => {
		store.findGroupByName.mockReturnValue(null);
		const res = router.handle(api('POST', '/api/groups/ghost/members', { username: 'bob' }));
		expect(res.status).toBe(404);
	});

	test('POST /api/groups/:name/members 用户不存在 → 404', () => {
		store.findGroupByName.mockReturnValue({ id: 1, name: 'team-a' });
		store.findByUsername.mockReturnValue(null);
		const res = router.handle(api('POST', '/api/groups/team-a/members', { username: 'ghost' }));
		expect(res.status).toBe(404);
	});

	test('POST /api/groups/:name/members 重复添加触发唯一约束 → 409', () => {
		store.findGroupByName.mockReturnValue({ id: 1, name: 'team-a' });
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'bob' });
		store.addGroupMember.mockImplementation(() => {
			throw new Error('UNIQUE constraint failed: group_users.user_id');
		});
		const res = router.handle(api('POST', '/api/groups/team-a/members', { username: 'bob' }));
		expect(res.status).toBe(409);
		expect((res.body as { error: { code: string } }).error.code).toBe('conflict');
	});

	test('POST /api/groups/:name/members 其他数据库错误 → 500', () => {
		store.findGroupByName.mockReturnValue({ id: 1, name: 'team-a' });
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'bob' });
		store.addGroupMember.mockImplementation(() => {
			throw new Error('disk full');
		});
		const res = router.handle(api('POST', '/api/groups/team-a/members', { username: 'bob' }));
		expect(res.status).toBe(500);
		expect(logger.error).toHaveBeenCalled();
	});

	test('POST /api/groups/:name/members 抛出非 Error 值 → 500', () => {
		store.findGroupByName.mockReturnValue({ id: 1, name: 'team-a' });
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'bob' });
		store.addGroupMember.mockImplementation(() => {
			throw 'boom';
		});
		const res = router.handle(api('POST', '/api/groups/team-a/members', { username: 'bob' }));
		expect(res.status).toBe(500);
	});

	test('DELETE /api/groups/:name/members/:username 移除成员', () => {
		store.findGroupByName.mockReturnValue({ id: 1, name: 'team-a' });
		store.findByUsername.mockReturnValue({ ...ADMIN_ROW, id: 2, username: 'bob' });
		const res = router.handle(api('DELETE', '/api/groups/team-a/members/bob'));
		expect(res.status).toBe(200);
		expect(store.removeGroupMember).toHaveBeenCalledWith(1, 2);
		expect(audit).toHaveBeenCalledWith('admin.group.member_removed', {
			username: 'bob',
			detail: { group: 'team-a' },
		});
	});

	test.each([
		['分组不存在', null, ADMIN_ROW],
		['用户不存在', { id: 1, name: 'team-a' }, null],
	])('DELETE /api/groups/:name/members/:username %s → 404', (_label, group, user) => {
		store.findGroupByName.mockReturnValue(group);
		store.findByUsername.mockReturnValue(user);
		const res = router.handle(api('DELETE', '/api/groups/team-a/members/bob'));
		expect(res.status).toBe(404);
	});
});
