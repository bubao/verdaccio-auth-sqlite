import type { Logger } from '@verdaccio/types';
import { createAdminRouter, type AdminRequest, type AdminRouterDeps } from '../../admin/router';
import type { SqliteStore } from '../../db';
import { createMessageCatalog, createTranslator } from '../../i18n';

/**
 * 管理 REST API 测试的共享夹具。
 *
 * 路由核心（src/admin/router.ts）是框架无关的纯函数，这里提供：
 * - logger / 管理员行的统一 mock；
 * - SqliteStore 的方法级 mock（按需配置返回值）；
 * - AdminRequest 与 Express Response 的桩对象；
 * - setupRouter()：一键搭建 deps + 路由实例。
 */

export const logger: Logger = {
	debug: jest.fn(),
	error: jest.fn(),
	info: jest.fn(),
	warn: jest.fn(),
	http: jest.fn(),
	trace: jest.fn(),
	child: jest.fn(),
};

/** 默认管理员行（role=admin），findByCredentials 缺省返回它 */
export const ADMIN_ROW = {
	id: 1,
	username: 'root',
	password: 'pw',
	role: 'admin',
	disabled_at: null,
	password_changed_at: '',
	created_at: '',
	updated_at: '',
};

/** root:pw 的 Basic Auth 头 */
export function adminHeader(): string {
	return `Basic ${Buffer.from('root:pw').toString('base64')}`;
}

/** SqliteStore 方法级 mock；各用例按需 mockReturnValue / mockImplementation */
export function mockStore() {
	return {
		findByCredentials: jest.fn(),
		findByUsername: jest.fn(),
		getLoginAttempt: jest.fn(),
		setLoginAttempt: jest.fn(),
		clearLoginAttempt: jest.fn(),
		createUser: jest.fn(),
		updatePassword: jest.fn(),
		updateRole: jest.fn(),
		setDisabled: jest.fn(),
		deleteUserCascade: jest.fn(),
		listUsers: jest.fn(),
		countUsers: jest.fn(),
		countAdmins: jest.fn(),
		countEnabledAdmins: jest.fn(),
		isLastEnabledAdmin: jest.fn(),
		ownedGroupCount: jest.fn(),
		listGroups: jest.fn(),
		groupMembers: jest.fn(),
		findGroupByName: jest.fn(),
		createGroup: jest.fn(),
		renameGroup: jest.fn(),
		deleteGroupCascade: jest.fn(),
		addGroupMember: jest.fn(),
		removeGroupMember: jest.fn(),
		registerPackage: jest.fn(),
		findPackageByName: jest.fn(),
		grantPackageToUser: jest.fn(),
		grantPackageToGroup: jest.fn(),
		revokePackageFromUser: jest.fn(),
		revokePackageFromGroup: jest.fn(),
		listPackageGrants: jest.fn(),
		createInvite: jest.fn(),
		getInvite: jest.fn(),
		revokeInvite: jest.fn(),
		listInvites: jest.fn(),
		listAuditEvents: jest.fn(),
		listRecentAuditEvents: jest.fn(),
		deleteAuditEventsBefore: jest.fn(),
		lockedAccounts: jest.fn(),
	};
}

export type MockStore = ReturnType<typeof mockStore>;

/** 构造归一化入站请求（query 空、body 空） */
export function makeRequest(method: string, path: string, options: Partial<AdminRequest> = {}): AdminRequest {
	return { method, path, query: {}, body: undefined, ...options };
}

/** 带管理员凭证的请求 */
export function api(method: string, path: string, body?: unknown, extra: Partial<AdminRequest> = {}): AdminRequest {
	return makeRequest(method, path, { body, authorization: adminHeader(), ...extra });
}

/** 模拟 Express Response，记录状态码、响应头与写出内容 */
export function fakeRes() {
	return {
		statusCode: 200,
		headers: {} as Record<string, string>,
		body: undefined as unknown,
		text: undefined as string | undefined,
		setHeader(key: string, value: string) {
			this.headers[key] = value;
		},
		status(code: number) {
			this.statusCode = code;
			return this;
		},
		send(text: string) {
			this.text = text;
		},
		json(body: unknown) {
			this.body = body;
		},
	};
}

export type FakeRes = ReturnType<typeof fakeRes>;

/** 组装管理路由依赖（独立消息目录实例，与插件/CLI 的隔离语义一致） */
export function createDeps(store: MockStore, overrides: Partial<AdminRouterDeps> = {}): AdminRouterDeps {
	const catalog = createMessageCatalog();
	return {
		store: store as unknown as SqliteStore,
		logger,
		t: createTranslator('zh-CN', catalog),
		passwordSecret: '',
		passwordIterations: 10000,
		maxLoginFailures: 5,
		lockoutMinutes: 15,
		passwordMaxAgeDays: 0,
		passwordPolicy: {},
		allowRegistration: true,
		locale: 'zh-CN',
		messages: catalog.table('zh-CN'),
		catalog: catalog.all(),
		locales: catalog.tags(),
		audit: jest.fn(),
		...overrides,
	};
}

/** 管理路由核心实例类型 */
export type AdminRouter = ReturnType<typeof createAdminRouter>;

export interface RouterContext {
	store: MockStore;
	audit: jest.Mock;
	deps: AdminRouterDeps;
	router: AdminRouter;
}

/** 一键搭建：store mock + deps + 路由实例；默认放行管理员凭证 */
export function setupRouter(overrides: Partial<AdminRouterDeps> = {}): RouterContext {
	const store = mockStore();
	store.findByCredentials.mockReturnValue(ADMIN_ROW);
	const audit = jest.fn();
	const deps = createDeps(store, { ...overrides, audit });
	const router = createAdminRouter(deps);
	return { store, audit, deps, router };
}
