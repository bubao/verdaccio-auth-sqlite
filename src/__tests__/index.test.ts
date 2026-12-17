import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import AuthSqlitePlugin, { PLUGIN_KEY } from '../index';

const logger = {
	debug: jest.fn(),
	error: jest.fn(),
	info: jest.fn(),
	warn: jest.fn(),
	http: jest.fn(),
	trace: jest.fn(),
	child: jest.fn(),
};

function buildConfig(overrides: Record<string, unknown> = {}): any {
	return {
		auth: {
			[PLUGIN_KEY]: {
				url: 'file::memory:',
				password_secret: 'secret',
				...overrides,
			},
		},
	};
}

/** 用内存 mock 替换真实 SqliteStore，避免插件用例依赖数据库 */
function createPlugin(store: any, config: any = buildConfig()): AuthSqlitePlugin {
	const plugin = new AuthSqlitePlugin(config, { logger } as any);
	(plugin as any).store = store;
	return plugin;
}

function mockStore(): any {
	return {
		findByCredentials: jest.fn(),
		findByUsername: jest.fn(),
		createUser: jest.fn(),
		updatePassword: jest.fn(),
		updateRole: jest.fn(),
		listUsers: jest.fn(),
		countUsers: jest.fn(),
		countAdmins: jest.fn(),
		groupsOf: jest.fn(),
		ownedGroupCount: jest.fn(),
		isPackageGranted: jest.fn(),
		deleteUserCascade: jest.fn(),
		getLoginAttempt: jest.fn(),
		setLoginAttempt: jest.fn(),
		clearLoginAttempt: jest.fn(),
		recordAuditEvent: jest.fn(),
		listAuditEvents: jest.fn(),
	};
}

describe('AuthSqlitePlugin', () => {
	test('构造：未显式提供时采用默认盐值与允许注册', () => {
		const dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-ctor-'));
		try {
			const plugin = new AuthSqlitePlugin(
				{ auth: { [PLUGIN_KEY]: { url: `file:${join(dir, 'p.db')}` } } } as any,
				{ logger } as any,
			);
			expect((plugin as any).password_secret).toBe('');
			expect((plugin as any).allow_registration).toBe(true);
			expect((plugin as any).max_login_failures).toBe(5);
			expect((plugin as any).lockout_minutes).toBe(15);
			expect((plugin as any).audit_enabled).toBe(true);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test.each([
		['缺少 auth 段', {} as any],
		['缺少 url 字段', { auth: { [PLUGIN_KEY]: {} } } as any],
		['url 为空串', { auth: { [PLUGIN_KEY]: { url: '' } } } as any],
		['config 本身缺失', undefined,],
	])('构造：%# 无效配置时抛错', (_label, config) => {
		expect(() => new AuthSqlitePlugin(config, { logger } as any)).toThrow(/missing required config/);
	});

	beforeEach(() => {
		jest.clearAllMocks();
	});

	test('缺少 auth-sqlite.url 配置时构造抛错', () => {
		expect(() => new AuthSqlitePlugin({} as any, { logger } as any)).toThrow(/auth-sqlite\.url/);
	});

	test('password_secret 为空时明文保存口令且角色为普通用户', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue(null);
		store.createUser.mockReturnValue({});
		const plugin = createPlugin(store, buildConfig({ password_secret: '' }));
		const cb = jest.fn();
		await plugin.adduser('alice', 'plain', cb);
		expect(store.createUser).toHaveBeenCalledWith({
			username: 'alice',
			password: 'plain',
			role: 'user',
		});
		expect(cb).toHaveBeenCalledWith(null, true);
	});

	test('password_secret 非空时口令被哈希', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue(null);
		store.createUser.mockReturnValue({});
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.adduser('alice', 'plain', cb);
		const data = store.createUser.mock.calls[0][0];
		expect(data.password).not.toBe('plain');
		expect(data.password).toHaveLength(128);
		expect(cb).toHaveBeenCalledWith(null, true);
	});

	test('authenticate 成功返回其所在分组名', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.getLoginAttempt.mockReturnValue(null);
		store.findByCredentials.mockReturnValue({ id: 1, username: 'alice' });
		store.groupsOf.mockReturnValue(['g1']);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.authenticate('alice', 'pw', cb);
		expect(cb).toHaveBeenCalledWith(null, ['g1']);
	});

	test('authenticate 口令错误时回传错误并累计失败次数', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.getLoginAttempt.mockReturnValue(null);
		store.findByCredentials.mockReturnValue(null);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.authenticate('alice', 'wrong', cb);
		expect(store.setLoginAttempt).toHaveBeenCalledWith('alice', 1, null);
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error).toBeInstanceOf(Error);
	});

	test('连续失败达到阈值后锁定账号（locked_until 被写入）', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.getLoginAttempt.mockReturnValue({ username: 'alice', fails: 4, locked_until: null });
		store.findByCredentials.mockReturnValue(null);
		const plugin = createPlugin(store, buildConfig({ max_login_failures: 5, lockout_minutes: 15 }));
		const cb = jest.fn();
		await plugin.authenticate('alice', 'wrong', cb);
		expect(store.setLoginAttempt).toHaveBeenCalledWith('alice', 0, expect.any(Number));
		const [, lockedUntil] = store.setLoginAttempt.mock.calls[0].slice(1);
		expect(lockedUntil).toBeGreaterThan(Date.now());
	});

	test('锁定期间即使口令正确也拒绝', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.getLoginAttempt.mockReturnValue({ username: 'alice', fails: 0, locked_until: Date.now() + 60_000 });
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.authenticate('alice', 'pw', cb);
		expect(store.findByCredentials).not.toHaveBeenCalled();
		const [, result] = cb.mock.calls[0];
		expect(result).toBe(false);
	});

	test('锁定过期后正确口令可登录并清零计数', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.getLoginAttempt.mockReturnValue({ username: 'alice', fails: 0, locked_until: Date.now() - 1 });
		store.findByCredentials.mockReturnValue({ id: 1, username: 'alice' });
		store.groupsOf.mockReturnValue([]);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.authenticate('alice', 'pw', cb);
		expect(store.clearLoginAttempt).toHaveBeenCalledWith('alice');
		expect(cb).toHaveBeenCalledWith(null, []);
	});

	test('认证成功后清除历史失败计数', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.getLoginAttempt.mockReturnValue({ username: 'alice', fails: 2, locked_until: null });
		store.findByCredentials.mockReturnValue({ id: 1, username: 'alice' });
		store.groupsOf.mockReturnValue([]);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.authenticate('alice', 'pw', cb);
		expect(store.clearLoginAttempt).toHaveBeenCalledWith('alice');
	});

	test('账号不存在时不记录失败（避免锁定窗口探测用户名）', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue(null);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.authenticate('ghost', 'pw', cb);
		expect(store.getLoginAttempt).not.toHaveBeenCalled();
		expect(store.setLoginAttempt).not.toHaveBeenCalled();
		expect(store.findByCredentials).not.toHaveBeenCalled();
		const [, result] = cb.mock.calls[0];
		expect(result).toBe(false);
	});

	test('max_login_failures=0 时关闭锁定', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.getLoginAttempt.mockReturnValue(null);
		store.findByCredentials.mockReturnValue(null);
		const plugin = createPlugin(store, buildConfig({ max_login_failures: 0 }));
		for (let i = 0; i < 9; i++) {
			const cb = jest.fn();
			await plugin.authenticate('alice', 'wrong', cb);
		}
		expect(store.setLoginAttempt).toHaveBeenCalledTimes(9);
		expect(store.setLoginAttempt.mock.calls.every(([, , until]) => until === null)).toBe(true);
	});

	test('审计：认证成功/失败、授权拒绝、注册与改密均写入事件', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.getLoginAttempt.mockReturnValue(null);
		store.findByCredentials.mockReturnValue({ id: 1, username: 'alice' });
		store.groupsOf.mockReturnValue([]);
		const plugin = createPlugin(store);

		await plugin.authenticate('alice', 'pw', jest.fn());
		expect(store.recordAuditEvent).toHaveBeenLastCalledWith('auth.success', { username: 'alice' });

		store.findByCredentials.mockReturnValue(null);
		await plugin.authenticate('alice', 'bad', jest.fn());
		expect(store.recordAuditEvent).toHaveBeenLastCalledWith('auth.failure', { username: 'alice', detail: { fails: 1 } });

		store.isPackageGranted.mockReturnValue(false);
		await plugin.allow_access({ name: 'alice' } as any, { name: 'pkg' }, jest.fn());
		expect(store.recordAuditEvent).toHaveBeenLastCalledWith('access.denied', { username: 'alice', packageName: 'pkg' });

		store.findByUsername.mockReturnValueOnce(null);
		store.createUser.mockReturnValue({});
		await plugin.adduser('bob', 'pw', jest.fn());
		expect(store.recordAuditEvent).toHaveBeenLastCalledWith('user.created', { username: 'bob' });

		store.findByCredentials.mockReturnValue({ id: 9, username: 'bob' });
		await plugin.changePassword('bob', 'old', 'new', jest.fn());
		expect(store.recordAuditEvent).toHaveBeenLastCalledWith('password.changed', { username: 'bob' });
	});

	test('审计开关关闭时不写入事件且不影响主流程', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.getLoginAttempt.mockReturnValue(null);
		store.findByCredentials.mockReturnValue({ id: 1, username: 'alice' });
		store.groupsOf.mockReturnValue([]);
		const plugin = createPlugin(store, buildConfig({ audit_enabled: false }));
		const cb = jest.fn();
		await plugin.authenticate('alice', 'pw', cb);
		expect(cb).toHaveBeenCalledWith(null, []);
		expect(store.recordAuditEvent).not.toHaveBeenCalled();
	});

	test('审计写库异常被吞掉，不影响主流程', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.getLoginAttempt.mockReturnValue(null);
		store.findByCredentials.mockReturnValue({ id: 1, username: 'alice' });
		store.groupsOf.mockReturnValue([]);
		store.recordAuditEvent.mockImplementation(() => {
			throw new Error('disk full');
		});
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.authenticate('alice', 'pw', cb);
		expect(cb).toHaveBeenCalledWith(null, []);
		expect(logger.error).toHaveBeenCalled();
	});

	test('adduser 已存在同名用户时失败且不写库', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.adduser('alice', 'pw', cb);
		expect(store.createUser).not.toHaveBeenCalled();
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error).toBeInstanceOf(Error);
	});

	test('changePassword 校验旧口令后才更新', async () => {
		const store = mockStore();
		store.findByCredentials.mockReturnValue({ id: 7, username: 'alice' });
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.changePassword('alice', 'old', 'new', cb);
		expect(store.updatePassword).toHaveBeenCalledWith(7, expect.not.stringMatching(/^new$/));
		expect(cb).toHaveBeenCalledWith(null, true);
	});

	test('changePassword 旧口令错误时拒绝', async () => {
		const store = mockStore();
		store.findByCredentials.mockReturnValue(null);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.changePassword('alice', 'bad', 'new', cb);
		expect(store.updatePassword).not.toHaveBeenCalled();
		const [, result] = cb.mock.calls[0];
		expect(result).toBe(false);
	});

	test('allow_access 拒绝匿名访问', async () => {
		const store = mockStore();
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_access({ name: undefined } as any, { name: 'pkg' }, cb);
		expect(store.findByUsername).not.toHaveBeenCalled();
		const [, result] = cb.mock.calls[0];
		expect(result).toBe(false);
	});

	test('allow_access 授权命中时放行', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.isPackageGranted.mockReturnValue(true);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_access({ name: 'alice' } as any, { name: 'pkg' }, cb);
		expect(cb).toHaveBeenCalledWith(null, true);
	});

	test('allow_publish 授权不匹配时拒绝', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.isPackageGranted.mockReturnValue(false);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_publish({ name: 'alice' } as any, { name: 'pkg' }, cb);
		const [, result] = cb.mock.calls[0];
		expect(result).toBe(false);
	});

	test('锁定注册时 adduser 拒绝且不写库', async () => {
		const store = mockStore();
		const plugin = createPlugin(store, buildConfig({ allow_registration: false }));
		const cb = jest.fn();
		await plugin.adduser('alice', 'pw', cb);
		expect(store.findByUsername).not.toHaveBeenCalled();
		expect(store.createUser).not.toHaveBeenCalled();
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error).toBeInstanceOf(Error);
	});

	test('匿名访问（user 无 name 字段）直接拒绝', async () => {
		const store = mockStore();
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_access({} as any, { name: 'pkg' }, cb);
		expect(store.findByUsername).not.toHaveBeenCalled();
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error).toBeInstanceOf(Error);
	});

	test('授权被拒且 pkg 缺字段时不报错', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.isPackageGranted.mockReturnValue(false);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_publish({ name: 'alice' } as any, undefined as any, cb);
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error).toBeInstanceOf(Error);
	});

	test('匿名访问（user 为 null）直接拒绝', async () => {
		const store = mockStore();
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_access(null as any, undefined as any, cb);
		expect(store.findByUsername).not.toHaveBeenCalled();
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error).toBeInstanceOf(Error);
	});

	test('授权时用户未注册（findByUser 返回 null）直接拒绝', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue(null);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_access({ name: 'ghost' } as any, { name: 'pkg' }, cb);
		expect(store.isPackageGranted).not.toHaveBeenCalled();
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error).toBeInstanceOf(Error);
	});

	test('授权入参 pkg 缺字段时不报错（按空包名处理）', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.isPackageGranted.mockReturnValue(true);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_publish({ name: 'alice' } as any, undefined as any, cb);
		expect(store.isPackageGranted).toHaveBeenCalledWith(expect.anything(), '');
		expect(cb).toHaveBeenCalledWith(null, true);
	});

	test('allow_unpublish 与 allow_access 走同一授权逻辑', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.isPackageGranted.mockReturnValue(true);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_unpublish({ name: 'alice' } as any, { name: 'pkg' }, cb);
		expect(cb).toHaveBeenCalledWith(null, true);
	});

	test('authenticate 数据层异常时回传统一错误文案', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.findByCredentials.mockImplementation(() => {
			throw new Error('connection lost');
		});
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.authenticate('alice', 'pw', cb);
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error?.message).toBe('error, try again');
	});

	test('授权数据层异常时回传统一错误文案', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.isPackageGranted.mockImplementation(() => {
			throw new Error('connection lost');
		});
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_access({ name: 'alice' } as any, { name: 'pkg' }, cb);
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error?.message).toBe('error, try again');
	});

	test('授权数据层异常且 pkg 缺字段时不报错', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.isPackageGranted.mockImplementation(() => {
			throw new Error('connection lost');
		});
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_publish({ name: 'alice' } as any, undefined as any, cb);
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error?.message).toBe('error, try again');
	});

	test('adduser 写库异常时回传失败', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue(null);
		store.createUser.mockImplementation(() => {
			throw new Error('constraint');
		});
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.adduser('alice', 'pw', cb);
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error?.message).toBe('error, try again');
	});

	test('changePassword 写库异常时回传失败', async () => {
		const store = mockStore();
		store.findByCredentials.mockReturnValue({ id: 7, username: 'alice' });
		store.updatePassword.mockImplementation(() => {
			throw new Error('io');
		});
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.changePassword('alice', 'old', 'new', cb);
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error?.message).toBe('error, try again');
	});
});
