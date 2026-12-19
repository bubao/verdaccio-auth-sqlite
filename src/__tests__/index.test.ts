import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import AuthSqlitePlugin, { PLUGIN_KEY } from '../index';
import * as pkg from '../index';
import { verifyPassword } from '../password';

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
		setDisabled: jest.fn(),
		listUsers: jest.fn(),
		countUsers: jest.fn(),
		countAdmins: jest.fn(),
		countEnabledAdmins: jest.fn(),
		isLastEnabledAdmin: jest.fn(),
		groupsOf: jest.fn(),
		ownedGroupCount: jest.fn(),
		isPackageGranted: jest.fn(),
		deleteUserCascade: jest.fn(),
		getLoginAttempt: jest.fn(),
		setLoginAttempt: jest.fn(),
		clearLoginAttempt: jest.fn(),
		recordAuditEvent: jest.fn(),
		listAuditEvents: jest.fn(),
		findUsableInvite: jest.fn(),
		createInvite: jest.fn(),
		getInvite: jest.fn(),
		listInvites: jest.fn(),
		revokeInvite: jest.fn(),
		markInviteUsed: jest.fn(),
	};
}

describe('AuthSqlitePlugin', () => {
	test('包入口导出 i18n 扩展 API（供自定义语言注册）', () => {
		expect(pkg.default).toBe(AuthSqlitePlugin);
		expect(pkg.PLUGIN_KEY).toBe('auth-sqlite');
		expect(pkg.DEFAULT_LOCALE).toBe('zh-CN');
		expect(pkg.LOCALES).toEqual(['zh-CN', 'en-US']);
		expect(typeof pkg.registerLocale).toBe('function');
		expect(typeof pkg.loadLocaleDir).toBe('function');
		expect(typeof pkg.availableLocales).toBe('function');
		expect(typeof pkg.createTranslator).toBe('function');
		expect(typeof pkg.createMessageCatalog).toBe('function');
		expect(typeof pkg.normalizeLocale).toBe('function');
		expect(typeof pkg.flattenMessages).toBe('function');
		expect(typeof pkg.unknownMessageKeys).toBe('function');
		expect(pkg.DEFAULT_LOCALE_DIR).toBe('locales');
	});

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
		['config 本身缺失', undefined],
	])('构造：%s 无效配置时抛错', (_label, config) => {
		expect(() => new AuthSqlitePlugin(config, { logger } as any)).toThrow(/缺少必需配置/);
	});

	beforeEach(() => {
		jest.clearAllMocks();
	});

	test('password_secret 为空时仍按随机盐哈希保存（无明文降级路径）', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue(null);
		store.createUser.mockReturnValue({});
		const plugin = createPlugin(store, buildConfig({ password_secret: '' }));
		const cb = jest.fn();
		await plugin.adduser('alice', 'plain', cb);
		const data = store.createUser.mock.calls[0][0];
		expect(data.username).toBe('alice');
		expect(data.role).toBe('user');
		expect(data.password).toMatch(/^v1\$/);
		expect(verifyPassword(data.password, 'plain')).toBe(true);
		expect(cb).toHaveBeenCalledWith(null, []);
	});

	test('password_secret 非空时口令按 per-user salt + pepper 哈希', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue(null);
		store.createUser.mockReturnValue({});
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.adduser('alice', 'plain', cb);
		const data = store.createUser.mock.calls[0][0];
		expect(data.password).not.toBe('plain');
		expect(data.password).toMatch(/^v1\$\d+\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
		expect(verifyPassword(data.password, 'plain', 'secret')).toBe(true);
		expect(verifyPassword(data.password, 'plain')).toBe(false);
		expect(cb).toHaveBeenCalledWith(null, []);
	});

	test('password_iterations 归一化：数字字符串生效、小数截断、非正/非有限回落、超上限钳制', () => {
		const ok = createPlugin(mockStore(), buildConfig({ password_iterations: '20000' }));
		expect((ok as any).password_iterations).toBe(20000);
		// 小数不是合法迭代数，按整数部分截断（仍为正，不回落）
		expect((createPlugin(mockStore(), buildConfig({ password_iterations: 1.9 })) as any).password_iterations).toBe(
			1,
		);
		for (const bad of [undefined, 'x', '', '   ', 0, -5, Number.NaN, Number.POSITIVE_INFINITY]) {
			const plugin = createPlugin(mockStore(), buildConfig({ password_iterations: bad }));
			expect((plugin as any).password_iterations).toBe(10000);
		}
		// 误配成天文数字时钳到上限，避免每次登录变成分钟级 CPU 消耗
		expect(
			(createPlugin(mockStore(), buildConfig({ password_iterations: 2_000_000 })) as any).password_iterations,
		).toBe(1_000_000);
	});

	test.each([
		['数字字符串', { max_login_failures: '7', lockout_minutes: '30', password_max_age_days: '90' }, 7, 30, 90],
		['负数抬底为 0', { max_login_failures: -3, lockout_minutes: -1, password_max_age_days: -9 }, 0, 0, 0],
		['小数截断', { max_login_failures: 2.9, lockout_minutes: 4.9, password_max_age_days: 5.9 }, 2, 4, 5],
		['非法值各自回落默认', { max_login_failures: 'x', lockout_minutes: '', password_max_age_days: {} }, 5, 15, 0],
		[
			'空串与空白串视为缺失',
			{ max_login_failures: '', lockout_minutes: '   ', password_max_age_days: true },
			5,
			15,
			0,
		],
	])('数值配置归一化：%s', (_label, overrides, failures, lockout, maxAge) => {
		const plugin = createPlugin(mockStore(), buildConfig(overrides));
		expect((plugin as any).max_login_failures).toBe(failures);
		expect((plugin as any).lockout_minutes).toBe(lockout);
		expect((plugin as any).password_max_age_days).toBe(maxAge);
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
		// 无显式分组时按约定回传 [用户名]（与 htpasswd 一致），不是空数组
		store.groupsOf.mockReturnValue([]);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.authenticate('alice', 'pw', cb);
		expect(store.clearLoginAttempt).toHaveBeenCalledWith('alice');
		expect(cb).toHaveBeenCalledWith(null, ['alice']);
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
		// max_login_failures<=0：完全不计数、不写锁定，管理口与 npm 登录同策略
		expect(store.setLoginAttempt).not.toHaveBeenCalled();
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
		expect(store.recordAuditEvent).toHaveBeenLastCalledWith('auth.failure', {
			username: 'alice',
			detail: { fails: 1 },
		});

		store.isPackageGranted.mockReturnValue(false);
		await plugin.allow_access({ name: 'alice' } as any, { name: 'pkg' }, jest.fn());
		expect(store.recordAuditEvent).toHaveBeenLastCalledWith('access.denied', {
			username: 'alice',
			packageName: 'pkg',
		});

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
		expect(cb).toHaveBeenCalledWith(null, ['alice']);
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
		expect(cb).toHaveBeenCalledWith(null, ['alice']);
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
		expect(cb).toHaveBeenCalledWith(null, []);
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

	test('changePassword 旧口令错误但用户存在 → 计入失败次数', async () => {
		const store = mockStore();
		store.findByCredentials.mockReturnValue(null);
		store.findByUsername.mockReturnValue({ id: 7, username: 'alice' });
		store.getLoginAttempt.mockReturnValue(null);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.changePassword('alice', 'bad', 'new', cb);
		expect(store.setLoginAttempt).toHaveBeenCalledWith('alice', 1, null);
		const [, result] = cb.mock.calls[0];
		expect(result).toBe(false);
	});

	test('changePassword 旧口令错误且用户不存在 → 不写失败计数（防用户名枚举）', async () => {
		const store = mockStore();
		store.findByCredentials.mockReturnValue(null);
		store.findByUsername.mockReturnValue(null);
		const plugin = createPlugin(store);
		await plugin.changePassword('ghost', 'bad', 'new', jest.fn());
		expect(store.setLoginAttempt).not.toHaveBeenCalled();
	});

	test('changePassword 成功即清除残留的失败计数与锁定窗口', async () => {
		const store = mockStore();
		store.findByCredentials.mockReturnValue({ id: 7, username: 'alice' });
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.changePassword('alice', 'old', 'new', cb);
		expect(store.clearLoginAttempt).toHaveBeenCalledWith('alice');
		expect(cb).toHaveBeenCalledWith(null, []);
	});

	test('allow_access 拒绝匿名访问', async () => {
		const store = mockStore();
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_access({ name: undefined } as any, { name: 'pkg' }, cb);
		expect(store.findByUsername).not.toHaveBeenCalled();
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error.status).toBe(401);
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

	test('allow_access 账号被禁用：持有效 token 也拒绝并记 access.disabled', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({
			id: 1,
			username: 'alice',
			disabled_at: '2026-01-01T00:00:00.000Z',
			password_changed_at: new Date().toISOString(),
		});
		store.isPackageGranted.mockReturnValue(true);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_access({ name: 'alice' } as any, { name: 'pkg' }, cb);
		// 状态门禁优先于包授权判定：禁用账号不应继续拿到授权结论
		expect(store.isPackageGranted).not.toHaveBeenCalled();
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error.status).toBe(403);
		expect(error.message).toContain('已被禁用');
		expect(store.recordAuditEvent).toHaveBeenLastCalledWith('access.disabled', {
			username: 'alice',
			packageName: 'pkg',
		});
	});

	test('allow_access 口令过期：包级操作一律拒绝并记 access.expired', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({
			id: 1,
			username: 'alice',
			disabled_at: null,
			password_changed_at: new Date(Date.now() - 100 * 86_400_000).toISOString(),
		});
		store.isPackageGranted.mockReturnValue(true);
		const plugin = createPlugin(store, buildConfig({ password_max_age_days: 90 }));
		const cb = jest.fn();
		await plugin.allow_access({ name: 'alice' } as any, undefined as any, cb);
		expect(store.isPackageGranted).not.toHaveBeenCalled();
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error.status).toBe(403);
		expect(error.message).toContain('密码已过期');
		// 包名为空（无 name）时审计字段应回落为空串，而不是 undefined
		expect(store.recordAuditEvent).toHaveBeenLastCalledWith('access.expired', {
			username: 'alice',
			packageName: '',
		});
	});

	test('allow_publish 授权不匹配时拒绝', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.isPackageGranted.mockReturnValue(false);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.allow_publish({ name: 'alice' } as any, { name: 'pkg' }, cb);
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error.status).toBe(403);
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

	test('授权时用户未注册（findByUsername 返回 null）直接拒绝', async () => {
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
		expect(store.isPackageGranted).toHaveBeenCalledWith(expect.anything(), '', 'allow');
		expect(cb).toHaveBeenCalledWith(null, true);
	});

	test('default_policy=deny 时按 deny 传给授权查询', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice' });
		store.isPackageGranted.mockReturnValue(false);
		const plugin = createPlugin(store, buildConfig({ default_policy: 'deny' }));
		const cb = jest.fn();
		await plugin.allow_access({ name: 'alice' } as any, { name: 'pkg' }, cb);
		expect(store.isPackageGranted).toHaveBeenCalledWith(expect.anything(), 'pkg', 'deny');
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error?.message).toBe('出错了，请稍后重试');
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
		expect(error?.message).toBe('出错了，请稍后重试');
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
		expect(error?.message).toBe('出错了，请稍后重试');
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
		expect(error?.message).toBe('出错了，请稍后重试');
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
		expect(error?.message).toBe('出错了，请稍后重试');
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
		expect(error?.message).toBe('出错了，请稍后重试');
	});

	test('password_policy：注册与改密统一执行策略（snake_case 配置归一化）', async () => {
		const policy = { min_length: 8, require_mixed_case: true, require_number: true };
		const store = mockStore();
		store.findByUsername.mockReturnValue(null);
		store.createUser.mockReturnValue({});
		const plugin = createPlugin(store, buildConfig({ password_policy: policy }));

		// 弱口令：长度不足 + 无大写 + 无数字
		const cb1 = jest.fn();
		await plugin.adduser('alice', 'short', cb1);
		expect(store.createUser).not.toHaveBeenCalled();
		expect(cb1.mock.calls[0][0].message).toContain('密码不符合策略');

		// 满足策略后通过
		await plugin.adduser('alice', 'Str0ngPass', jest.fn());
		expect(store.createUser).toHaveBeenCalledTimes(1);

		// 改密同样校验
		store.findByCredentials.mockReturnValue({ id: 1, username: 'alice' });
		const cb2 = jest.fn();
		await plugin.changePassword('alice', 'old', 'weak', cb2);
		expect(store.updatePassword).not.toHaveBeenCalled();
		expect(cb2.mock.calls[0][0].message).toContain('密码不符合策略');
	});

	test('password_policy 未配置时不校验（向后兼容）', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue(null);
		store.createUser.mockReturnValue({});
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.adduser('alice', 'x', cb);
		expect(cb).toHaveBeenCalledWith(null, []);
	});

	test('locale：en-US 输出英文文案；非法值回落默认中文', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue(null);
		store.createUser.mockImplementation(() => {
			throw new Error('io');
		});

		const en = createPlugin(store, buildConfig({ locale: 'en-US' }));
		const cbEn = jest.fn();
		await en.adduser('alice', 'pw', cbEn);
		expect(cbEn.mock.calls[0][0].message).toBe('error, try again');

		// 无法识别的标签回落默认语言（zh-CN），保证不出现静默丢文案
		const zh = createPlugin(store, buildConfig({ locale: 'klingon' }));
		const cbZh = jest.fn();
		await zh.adduser('bob', 'pw', cbZh);
		expect(cbZh.mock.calls[0][0].message).toBe('出错了，请稍后重试');
	});

	test('locale_dir：加载自定义语言目录后可用新语言渲染', async () => {
		const dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-locale-'));
		try {
			writeFileSync(join(dir, 'fr-FR.json'), JSON.stringify({ 'error.generic': 'erreur, réessayez' }));
			const store = mockStore();
			store.findByUsername.mockReturnValue(null);
			store.createUser.mockImplementation(() => {
				throw new Error('io');
			});
			const plugin = createPlugin(store, buildConfig({ locale: 'fr-FR', locale_dir: dir }));
			const cb = jest.fn();
			await plugin.adduser('alice', 'pw', cb);
			expect(cb.mock.calls[0][0].message).toBe('erreur, réessayez');
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test('locale_dir 不存在时构造抛错（消息跟随语言）', () => {
		const missing = join(tmpdir(), 'missing-locale-dir-xyz');
		expect(() => new AuthSqlitePlugin(buildConfig({ locale_dir: missing }), { logger } as any)).toThrow(
			/语言目录加载失败|failed to load locale directory/,
		);
	});

	test('messages：内联覆盖优先级高于 locale_dir，未提及键保持原样', async () => {
		const dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-locale-'));
		try {
			writeFileSync(join(dir, 'zh-CN.json'), JSON.stringify({ 'error.generic': '来自目录' }));
			const store = mockStore();
			store.findByUsername.mockReturnValue(null);
			store.createUser.mockImplementation(() => {
				throw new Error('io');
			});
			const plugin = createPlugin(
				store,
				buildConfig({ locale: 'zh-CN', locale_dir: dir, messages: { 'error.generic': '来自内联' } }),
			);
			const cb = jest.fn();
			await plugin.adduser('alice', 'pw', cb);
			expect(cb.mock.calls[0][0].message).toBe('来自内联');
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test('messages：支持嵌套写法；空对象不生效；非法值抛错', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue(null);
		store.createUser.mockImplementation(() => {
			throw new Error('io');
		});
		const nested = createPlugin(store, buildConfig({ messages: { error: { generic: '嵌套内联' } } }));
		const cbNested = jest.fn();
		await nested.adduser('alice', 'pw', cbNested);
		expect(cbNested.mock.calls[0][0].message).toBe('嵌套内联');

		const emptyStore = mockStore();
		emptyStore.findByUsername.mockReturnValue(null);
		emptyStore.createUser.mockImplementation(() => {
			throw new Error('io');
		});
		const empty = createPlugin(emptyStore, buildConfig({ messages: {} }));
		const cbEmpty = jest.fn();
		await empty.adduser('bob', 'pw', cbEmpty);
		expect(cbEmpty.mock.calls[0][0].message).toBe('出错了，请稍后重试');

		expect(() => createPlugin(mockStore(), buildConfig({ messages: 'bad' as any }))).toThrow(/自定义文案配置无效/);
	});

	test('locale_check=warn：未知键触发 logger.warn 且不抛错', () => {
		logger.warn.mockClear();
		createPlugin(mockStore(), buildConfig({ locale_check: 'warn', messages: { 'ui.typo': 'x' } }));
		expect(logger.warn).toHaveBeenCalledTimes(1);
		expect(String(logger.warn.mock.calls[0][0])).toContain('ui.typo');
	});

	test('locale_check=error：未知键直接构造抛错', () => {
		expect(() =>
			createPlugin(mockStore(), buildConfig({ locale_check: 'error', messages: { typo: 'x' } })),
		).toThrow(/未知消息键/);
	});

	test('locale_check 开启但无未知键：不告警、不抛错', () => {
		logger.warn.mockClear();
		expect(() => createPlugin(mockStore(), buildConfig({ locale_check: 'warn' }))).not.toThrow();
		expect(logger.warn).not.toHaveBeenCalled();
		expect(() => createPlugin(mockStore(), buildConfig({ locale_check: 'error' }))).not.toThrow();
	});

	test('locale_check 非法值按 off 处理（无告警、不抛错）', () => {
		logger.warn.mockClear();
		createPlugin(mockStore(), buildConfig({ locale_check: 'yolo', messages: { typo: 'x' } }));
		expect(logger.warn).not.toHaveBeenCalled();
	});

	test('约定目录 locales/：存在即自动加载（无需 locale_dir）', async () => {
		const cwd = mkdtempSync(join(tmpdir(), 'auth-sqlite-cwd-'));
		const previous = process.cwd();
		try {
			mkdirSync(join(cwd, 'locales'));
			writeFileSync(join(cwd, 'locales', 'fr.yaml'), 'error:\n  generic: erreur yaml\n');
			process.chdir(cwd);
			const store = mockStore();
			store.findByUsername.mockReturnValue(null);
			store.createUser.mockImplementation(() => {
				throw new Error('io');
			});
			const plugin = createPlugin(store, buildConfig({ locale: 'fr' }));
			const cb = jest.fn();
			await plugin.adduser('alice', 'pw', cb);
			expect(cb.mock.calls[0][0].message).toBe('erreur yaml');
		} finally {
			process.chdir(previous);
			rmSync(cwd, { recursive: true, force: true });
		}
	});

	test('约定目录 locales/：缺失时静默跳过', () => {
		const cwd = mkdtempSync(join(tmpdir(), 'auth-sqlite-cwd-'));
		const previous = process.cwd();
		try {
			process.chdir(cwd);
			expect(() => createPlugin(mockStore())).not.toThrow();
		} finally {
			process.chdir(previous);
			rmSync(cwd, { recursive: true, force: true });
		}
	});

	test('changePassword 拒绝新旧口令相同', async () => {
		const store = mockStore();
		store.findByCredentials.mockReturnValue({ id: 7, username: 'alice' });
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.changePassword('alice', 'same', 'same', cb);
		expect(store.updatePassword).not.toHaveBeenCalled();
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error?.message).toContain('新密码不能与旧密码相同');
	});

	test('changePassword 账号被禁用时拒绝改密', async () => {
		const store = mockStore();
		store.findByCredentials.mockReturnValue({
			id: 7,
			username: 'alice',
			disabled_at: '2026-01-01T00:00:00.000Z',
			password_changed_at: new Date().toISOString(),
		});
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.changePassword('alice', 'old', 'new', cb);
		expect(store.updatePassword).not.toHaveBeenCalled();
		const [error, result] = cb.mock.calls[0];
		expect(result).toBe(false);
		expect(error?.message).toContain('已被禁用');
		expect(store.recordAuditEvent).toHaveBeenLastCalledWith('auth.disabled', { username: 'alice' });
	});

	test('changePassword 允许过期账号改密（这是解除过期的唯一自助途径）', async () => {
		const store = mockStore();
		store.findByCredentials.mockReturnValue({
			id: 7,
			username: 'alice',
			disabled_at: null,
			password_changed_at: new Date(Date.now() - 100 * 86_400_000).toISOString(),
		});
		const plugin = createPlugin(store, buildConfig({ password_max_age_days: 90 }));
		const cb = jest.fn();
		await plugin.changePassword('alice', 'old', 'new', cb);
		expect(store.updatePassword).toHaveBeenCalled();
		expect(cb.mock.calls[0][0]).toBeNull();
	});

	test('password_max_age_days：过期账号认证被拒并记录 auth.expired', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({
			id: 1,
			username: 'alice',
			password_changed_at: new Date(Date.now() - 100 * 86_400_000).toISOString(),
		});
		store.getLoginAttempt.mockReturnValue(null);
		store.findByCredentials.mockReturnValue({ id: 1, username: 'alice' });
		const plugin = createPlugin(store, buildConfig({ password_max_age_days: 90 }));
		const cb = jest.fn();
		await plugin.authenticate('alice', 'pw', cb);
		expect(cb.mock.calls[0][0].message).toContain('密码已过期');
		expect(store.recordAuditEvent).toHaveBeenLastCalledWith('auth.expired', { username: 'alice' });
	});

	test('禁用账号认证被拒：优先于口令校验，记 auth.disabled', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({
			id: 1,
			username: 'alice',
			password_changed_at: null,
			disabled_at: '2026-01-01T00:00:00.000Z',
		});
		store.getLoginAttempt.mockReturnValue(null);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.authenticate('alice', 'pw', cb);
		const [error, groups] = cb.mock.calls[0];
		expect(groups).toBe(false);
		expect(error?.message).toContain('已被禁用');
		expect(store.recordAuditEvent).toHaveBeenLastCalledWith('auth.disabled', { username: 'alice' });
		// 身份已确认禁用，不再做口令比对与失败计数
		expect(store.findByCredentials).not.toHaveBeenCalled();
		expect(store.setLoginAttempt).not.toHaveBeenCalled();
	});

	test('启用账号（disabled_at 为 null）不触发禁用拦截', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({ id: 1, username: 'alice', disabled_at: null });
		store.getLoginAttempt.mockReturnValue(null);
		store.findByCredentials.mockReturnValue({ id: 1, username: 'alice' });
		store.groupsOf.mockReturnValue([]);
		const plugin = createPlugin(store);
		const cb = jest.fn();
		await plugin.authenticate('alice', 'pw', cb);
		expect(cb).toHaveBeenCalledWith(null, ['alice']);
	});

	test('password_max_age_days 未过期时正常登录；未配置时不启用该策略', async () => {
		const store = mockStore();
		store.findByUsername.mockReturnValue({
			id: 1,
			username: 'alice',
			password_changed_at: new Date(Date.now() - 10 * 86_400_000).toISOString(),
		});
		store.getLoginAttempt.mockReturnValue(null);
		store.findByCredentials.mockReturnValue({ id: 1, username: 'alice' });
		store.groupsOf.mockReturnValue([]);
		const plugin = createPlugin(store, buildConfig({ password_max_age_days: 90 }));
		const cb = jest.fn();
		await plugin.authenticate('alice', 'pw', cb);
		expect(cb).toHaveBeenCalledWith(null, ['alice']);

		const store2 = mockStore();
		store2.findByUsername.mockReturnValue({
			id: 1,
			username: 'bob',
			password_changed_at: new Date(Date.now() - 400 * 86_400_000).toISOString(),
		});
		store2.getLoginAttempt.mockReturnValue(null);
		store2.findByCredentials.mockReturnValue({ id: 1, username: 'bob' });
		store2.groupsOf.mockReturnValue([]);
		const plugin2 = createPlugin(store2); // 默认 0 = 永不过期
		const cb2 = jest.fn();
		await plugin2.authenticate('bob', 'pw', cb2);
		expect(cb2).toHaveBeenCalledWith(null, ['bob']);
	});

	test('锁定注册时凭有效邀请码可开户，并消费邀请码', async () => {
		const store = mockStore();
		store.findUsableInvite.mockReturnValue({ code: 'INVITE-1', used_at: null });
		store.findByUsername.mockReturnValueOnce(null);
		store.createUser.mockReturnValue({ id: 42, username: 'alice' });
		store.markInviteUsed.mockReturnValue(true);
		const plugin = createPlugin(store, buildConfig({ allow_registration: false }));
		const cb = jest.fn();
		await plugin.adduser('alice', 'INVITE-1', cb);
		expect(store.createUser).toHaveBeenCalledWith({
			username: 'alice',
			password: expect.any(String),
			role: 'user',
		});
		expect(store.markInviteUsed).toHaveBeenCalledWith('INVITE-1', 42);
		expect(store.recordAuditEvent).toHaveBeenCalledWith('invite.used', {
			username: 'alice',
			detail: { code: 'INVITE-1' },
		});
		expect(cb).toHaveBeenCalledWith(null, []);
	});

	test('锁定注册且邀请码无效（不存在/已用/过期）时拒绝', async () => {
		const store = mockStore();
		store.findUsableInvite.mockReturnValue(null);
		const plugin = createPlugin(store, buildConfig({ allow_registration: false }));
		const cb = jest.fn();
		await plugin.adduser('alice', 'bad-code', cb);
		expect(store.createUser).not.toHaveBeenCalled();
		expect(cb.mock.calls[0][0].message).toContain('注册功能已关闭');
	});

	test('邀请码并发消费失败时回滚新建的账号', async () => {
		const store = mockStore();
		store.findUsableInvite.mockReturnValue({ code: 'INVITE-1', used_at: null });
		store.findByUsername.mockReturnValueOnce(null);
		store.createUser.mockReturnValue({ id: 42, username: 'alice' });
		store.markInviteUsed.mockReturnValue(false);
		const plugin = createPlugin(store, buildConfig({ allow_registration: false }));
		const cb = jest.fn();
		await plugin.adduser('alice', 'INVITE-1', cb);
		expect(store.deleteUserCascade).toHaveBeenCalledWith(42);
		expect(cb.mock.calls[0][0].message).toContain('并发');
	});

	describe('宿主配置形态兼容（Verdaccio 6 legacy 合并 / 7 直传子段）', () => {
		test('v7 auth 形态：第一参数仅插件子段，认证配置从 options.config 读取', () => {
			const full = buildConfig({ password_iterations: 20000 });
			const plugin = new AuthSqlitePlugin(full.auth[PLUGIN_KEY], { logger, config: full } as any);
			(plugin as any).store = mockStore();
			expect((plugin as any).password_iterations).toBe(20000);
			expect((plugin as any).password_secret).toBe('secret');
		});

		test('v6 legacy 形态：options.config 缺失时把第一参数本身视为插件配置', () => {
			const plugin = new AuthSqlitePlugin(
				{ url: 'file::memory:', password_secret: 'secret', password_iterations: 20000 } as any,
				{ logger } as any,
			);
			(plugin as any).store = mockStore();
			expect((plugin as any).password_iterations).toBe(20000);
			expect((plugin as any).password_secret).toBe('secret');
		});

		test('v7 middleware 形态：第一参数仅 enabled 子段，仍从全量配置解析且默认挂载', () => {
			const full = buildConfig();
			full.middlewares = { [PLUGIN_KEY]: { enabled: true } };
			const plugin = new AuthSqlitePlugin({ enabled: true }, { logger, config: full } as any);
			(plugin as any).store = mockStore();
			const app = { use: jest.fn() };
			(plugin as any).register_middlewares(app);
			expect(app.use).toHaveBeenCalledTimes(1);
		});

		test('middleware 关闭开关在 v7 形态下同样生效', () => {
			const full = buildConfig();
			full.middlewares = { [PLUGIN_KEY]: { enabled: false } };
			const plugin = new AuthSqlitePlugin({ enabled: false }, { logger, config: full } as any);
			(plugin as any).store = mockStore();
			const app = { use: jest.fn() };
			(plugin as any).register_middlewares(app);
			expect(app.use).not.toHaveBeenCalled();
		});
	});
});
