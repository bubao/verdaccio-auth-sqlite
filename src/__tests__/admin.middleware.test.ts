import { ADMIN_MOUNT_PATH, createAdminRouter, toExpressMiddleware, type AdminRouterDeps } from '../admin/router';
import AuthSqlitePlugin, { PLUGIN_KEY } from '../plugin';
import {
	ADMIN_ROW,
	adminHeader,
	createDeps,
	fakeRes,
	logger,
	mockStore,
	type FakeRes,
	type MockStore,
} from './helpers/admin';

/**
 * Express 桥接层（toExpressMiddleware）与插件挂载（register_middlewares）。
 */
describe('toExpressMiddleware（Express 桥接）', () => {
	let store: MockStore;
	let deps: AdminRouterDeps;

	beforeEach(() => {
		jest.clearAllMocks();
		store = mockStore();
		store.findByCredentials.mockReturnValue(ADMIN_ROW);
		store.listUsers.mockReturnValue([]);
		store.listAuditEvents.mockReturnValue([]);
		deps = createDeps(store);
	});

	function mount() {
		const middleware = toExpressMiddleware((req) => createAdminRouter(deps).handle(req));
		return (req: Record<string, unknown>, res?: FakeRes) => {
			const response = res ?? fakeRes();
			middleware(req as never, response as never);
			return response;
		};
	}

	test('GET 请求解析路径与查询串并回写 JSON', () => {
		const run = mount();
		const res = run({ url: '/api/audit?limit=9', method: 'GET', headers: { authorization: adminHeader() } });
		expect(res.statusCode).toBe(200);
		expect(store.listAuditEvents).toHaveBeenCalledWith(9);
		expect(res.body).toEqual([]);
	});

	test('路径尾部斜杠被归一化', () => {
		const run = mount();
		const res = run({ url: '/api/meta/', method: 'GET', headers: {} });
		expect(res.statusCode).toBe(200);
		expect((res.body as Record<string, unknown>).name).toBe('auth-sqlite');
	});

	test('缺少 method 时按 GET 处理', () => {
		const run = mount();
		const res = run({ url: '/api/meta', headers: {} });
		expect(res.statusCode).toBe(200);
	});

	test('缺少 headers 时不报错', () => {
		const run = mount();
		const res = run({ url: '/api/meta', method: 'GET' });
		expect(res.statusCode).toBe(200);
	});

	test('Authorization 头透传到路由核心', () => {
		const run = mount();
		const res = run({ url: '/api/users', method: 'GET', headers: { authorization: adminHeader() } });
		expect(res.statusCode).toBe(200);
		expect(store.findByCredentials).toHaveBeenCalledWith('root', 'pw', '');
	});

	test('401 响应写出 WWW-Authenticate 头', () => {
		const run = mount();
		const res = run({ url: '/api/users', method: 'GET', headers: {} });
		expect(res.statusCode).toBe(401);
		expect(res.headers['WWW-Authenticate']).toBe('Basic realm="auth-sqlite-admin"');
	});

	test('透传宿主身份 req.remote_user（存在时不回落 Basic Auth）', () => {
		store.findByUsername.mockReturnValue(ADMIN_ROW);
		const run = mount();
		const res = run({
			url: '/api/users',
			method: 'GET',
			headers: {},
			remote_user: { name: 'root', groups: [] },
		});
		expect(res.statusCode).toBe(200);
		expect(store.findByUsername).toHaveBeenCalledWith('root');
		expect(store.findByCredentials).not.toHaveBeenCalled();
	});

	test('文本响应写出 Content-Type 与自定义头', () => {
		store.listRecentAuditEvents.mockReturnValue([]);
		const run = mount();
		const res = run({
			url: '/api/audit/export?format=csv',
			method: 'GET',
			headers: { authorization: adminHeader() },
		});
		expect(res.statusCode).toBe(200);
		expect(res.headers['Content-Type']).toBe('text/csv; charset=utf-8');
		expect(res.headers['Content-Disposition']).toBe('attachment; filename="audit.csv"');
		expect(res.text).toBe('id,event,username,package,detail,created_at');
	});

	test('文本响应未指定 contentType 时回落 text/plain', () => {
		const middleware = toExpressMiddleware(() => ({ status: 200, text: 'hello' }));
		const res = fakeRes();
		middleware({ url: '/x', method: 'GET', headers: {} } as never, res as never);
		expect(res.statusCode).toBe(200);
		expect(res.headers['Content-Type']).toBe('text/plain; charset=utf-8');
		expect(res.text).toBe('hello');
	});

	test('缺少 url 时按根路径处理（覆盖 ?? 兜底）', () => {
		const run = mount();
		const res = run({ method: 'GET', headers: {} });
		expect(res.statusCode).toBe(404);
		expect((res.body as { error: { code: string } }).error.code).toBe('not_found');
	});

	test('URL 解析抛错时保留原始路径继续分发（兜底分支）', () => {
		let reads = 0;
		const req = {
			get url(): string {
				reads += 1;
				if (reads > 1) {
					throw new Error('getter boom');
				}
				return '/api/meta';
			},
			method: 'GET',
			headers: {},
		};
		const run = mount();
		const res = run(req);
		expect(res.statusCode).toBe(200);
		expect((res.body as Record<string, unknown>).name).toBe('auth-sqlite');
	});
});

describe('AuthSqlitePlugin.register_middlewares', () => {
	const loggerInfo = logger.info;

	function buildConfig(overrides: Record<string, unknown> = {}): any {
		return {
			auth: {
				[PLUGIN_KEY]: {
					url: 'file::memory:',
					password_secret: '',
					...overrides,
				},
			},
		};
	}

	function storeMockForMount() {
		return {
			findByCredentials: jest.fn().mockReturnValue(ADMIN_ROW),
			findByUsername: jest.fn(),
			getLoginAttempt: jest.fn().mockReturnValue(null),
			setLoginAttempt: jest.fn(),
			clearLoginAttempt: jest.fn(),
			createUser: jest.fn(),
			listUsers: jest.fn().mockReturnValue([]),
			recordAuditEvent: jest.fn(),
		};
	}

	beforeEach(() => {
		jest.clearAllMocks();
	});

	test('middlewares.auth-sqlite.enabled=false 时不挂载', () => {
		const plugin = new AuthSqlitePlugin({ ...buildConfig(), middlewares: { [PLUGIN_KEY]: { enabled: false } } }, {
			logger,
		} as any);
		const app = { use: jest.fn() };
		plugin.register_middlewares(app as any);
		expect(app.use).not.toHaveBeenCalled();
		expect(loggerInfo).toHaveBeenCalledWith(expect.stringContaining('enabled=false'));
	});

	test('auth.auth-sqlite.middleware_enabled=true 优先于 middlewares 段（仍挂载）', () => {
		const plugin = new AuthSqlitePlugin(
			{ ...buildConfig({ middleware_enabled: true }), middlewares: { [PLUGIN_KEY]: { enabled: false } } },
			{ logger } as any,
		);
		const app = { use: jest.fn() };
		plugin.register_middlewares(app as any);
		expect(app.use).toHaveBeenCalledTimes(1);
	});

	test('auth.auth-sqlite.middleware_enabled=false 时不挂载', () => {
		const plugin = new AuthSqlitePlugin(buildConfig({ middleware_enabled: false }), { logger } as any);
		const app = { use: jest.fn() };
		plugin.register_middlewares(app as any);
		expect(app.use).not.toHaveBeenCalled();
	});

	test('middlewares.auth-sqlite.enabled 缺省时挂载到 /admin-sqlite', () => {
		const plugin = new AuthSqlitePlugin(buildConfig(), { logger } as any);
		const app = { use: jest.fn() };
		plugin.register_middlewares(app as any);
		expect(app.use).toHaveBeenCalledTimes(1);
		expect(app.use.mock.calls[0][0]).toBe(ADMIN_MOUNT_PATH);
		expect(typeof app.use.mock.calls[0][1]).toBe('function');
		expect(loggerInfo).toHaveBeenCalledWith(expect.stringContaining('/admin-sqlite/api'));
	});

	test('middlewares 段存在但未提供 enabled 字段时仍挂载', () => {
		const plugin = new AuthSqlitePlugin({ ...buildConfig(), middlewares: { [PLUGIN_KEY]: {} } }, { logger } as any);
		const app = { use: jest.fn() };
		plugin.register_middlewares(app as any);
		expect(app.use).toHaveBeenCalledTimes(1);
	});

	test('middlewares 段存在但无本插件键时仍挂载（默认启用）', () => {
		const plugin = new AuthSqlitePlugin({ ...buildConfig(), middlewares: { 'other-plugin': {} } }, {
			logger,
		} as any);
		const app = { use: jest.fn() };
		plugin.register_middlewares(app as any);
		expect(app.use).toHaveBeenCalledTimes(1);
	});

	test('挂载的中间件可访问匿名 meta 端点', () => {
		const plugin = new AuthSqlitePlugin(buildConfig(), { logger } as any);
		const app = { use: jest.fn() };
		plugin.register_middlewares(app as any);
		const middleware = app.use.mock.calls[0][1] as (req: unknown, res: unknown) => void;
		const res = fakeRes();
		middleware({ url: '/api/meta', method: 'GET', headers: {} }, res);
		expect(res.statusCode).toBe(200);
		expect((res.body as Record<string, unknown>).name).toBe('auth-sqlite');
	});

	test('挂载的中间件复用插件的 store 与盐值', () => {
		const plugin = new AuthSqlitePlugin(buildConfig(), { logger } as any);
		const app = { use: jest.fn() };
		(plugin as any).store = storeMockForMount();
		plugin.register_middlewares(app as any);
		const middleware = app.use.mock.calls[0][1] as (req: unknown, res: unknown) => void;
		const res = fakeRes();
		middleware({ url: '/api/users', method: 'GET', headers: { authorization: adminHeader() } }, res);
		expect(res.statusCode).toBe(200);
		expect((plugin as any).store.findByCredentials).toHaveBeenCalledWith('root', 'pw', '');
	});

	test('挂载的中间件写操作经 safeAudit 落审计（覆盖 audit 注入）', () => {
		const plugin = new AuthSqlitePlugin(buildConfig(), { logger } as any);
		const app = { use: jest.fn() };
		const mountedStore = storeMockForMount();
		mountedStore.findByUsername.mockReturnValue(null);
		mountedStore.createUser.mockReturnValue({ ...ADMIN_ROW, id: 9, username: 'alice', role: 'user' });
		(plugin as any).store = mountedStore;
		plugin.register_middlewares(app as any);
		const middleware = app.use.mock.calls[0][1] as (req: unknown, res: unknown) => void;
		const res = fakeRes();
		middleware(
			{
				url: '/api/users',
				method: 'POST',
				headers: { authorization: adminHeader() },
				body: { username: 'alice', password: 'pw' },
			},
			res,
		);
		expect(res.statusCode).toBe(201);
		expect(mountedStore.recordAuditEvent).toHaveBeenCalledWith('admin.user.created', {
			username: 'alice',
			detail: { role: 'user' },
		});
	});
});
