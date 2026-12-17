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
				url: 'file:./test.db',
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
		store.findByCredentials.mockReturnValue({ id: 1, username: 'alice' });
		store.groupsOf.mockReturnValue(['g1']);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.authenticate('alice', 'pw', cb);
		expect(cb).toHaveBeenCalledWith(null, ['g1']);
	});

	test('authenticate 口令错误时回传错误', async () => {
		const store = mockStore();
		store.findByCredentials.mockReturnValue(null);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.authenticate('alice', 'wrong', cb);
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error).toBeInstanceOf(Error);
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
