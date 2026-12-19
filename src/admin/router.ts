import { randomBytes } from 'node:crypto';
import { Logger } from '@verdaccio/types';
import { SqliteStore, UserRow } from '../db';
import { hashPassword, checkPassword, PasswordPolicy } from '../password';
import { describePasswordIssues } from '../password/issues';
import { Messages, Translator } from '../i18n';
import { resolveGrantTarget } from '../grants';
import { isAdminRole } from '../roles';
import { AUDIT_QUERY_MAX_ROWS } from '../constants';
import { clearStaleAttempt, isAccountLocked, recordFailedAttempt } from '../auth/lockout';
import { consumeDummyVerification, resolveAccountBlock } from '../auth/shared';

/**
 * 管理台 REST API（供插件自带的浏览器管理台 SPA 调用）。
 *
 * 设计为框架无关：路由核心只处理 {@link AdminRequest} 并返回 {@link AdminResponse}，
 * 由 {@link toExpressMiddleware} 桥接到 Express；插件侧复用现有 {@link SqliteStore}，
 * 不引入任何新的运行时依赖。所有写操作先经 {@link requireAdmin} 校验 Basic Auth
 * 管理员身份，并按需写入审计事件（受插件 audit_enabled 开关约束）。
 */

/** 挂载在 Verdaccio 同一端口下的路径前缀 */
export const ADMIN_MOUNT_PATH = '/admin-sqlite';

/** 管理 API 所需依赖（由插件实例注入） */
export interface AdminRouterDeps {
	store: SqliteStore;
	logger: Logger;
	t: Translator;
	passwordSecret: string;
	/** PBKDF2 迭代数（与认证侧同一配置） */
	passwordIterations: number;
	/** 连续失败锁定阈值；0 关闭 */
	maxLoginFailures: number;
	/** 锁定时长（分钟） */
	lockoutMinutes: number;
	/** 口令最大有效期（天）；与认证侧共用同一配置 */
	passwordMaxAgeDays: number;
	passwordPolicy: PasswordPolicy;
	allowRegistration: boolean;
	locale: string;
	/** 当前语言的消息表（公开 /api/meta 只回应当前语言，避免未认证泄露全量文案） */
	messages: Messages;
	/** 全部已注册语言目录（locale -> 文案），仅认证端点 /api/messages 返回 */
	catalog: Record<string, Messages>;
	/** 可用语言标签列表（含当前语言），供前端渲染语言选择器 */
	locales: string[];
	/** 写审计事件（插件 safeAudit，关闭时静默丢弃） */
	audit: (
		event: string,
		fields: { username?: string; packageName?: string; detail?: Record<string, unknown> },
	) => void;
}

/** 归一化后的入站请求（query 已解析、path 已去尾斜杠） */
export interface AdminRequest {
	method: string;
	path: string;
	query: Record<string, string>;
	body: unknown;
	authorization?: string;
	accept?: string;
	/**
	 * 宿主认证层已校验通过的用户（`req.remote_user`）。
	 *
	 * Verdaccio 7 起，默认安全策略只接受 Bearer：Basic 在登录端点之外会被
	 * `@verdaccio/auth` 直接拒绝（401），根本到不了本插件。因此管理 API 必须
	 * 认可宿主已验证的身份；为空时回退到自带 Basic 校验（Verdaccio 6 legacy
	 * 与直连客户端仍走这条路径）。
	 */
	remoteUser?: { name?: string; groups?: string[] } | null;
}

/** 出站响应：JSON（body）或纯文本/HTML（text + contentType）二选一 */
export interface AdminResponse {
	status: number;
	body?: unknown;
	text?: string;
	contentType?: string;
	headers?: Record<string, string>;
}

/** 通过管理员校验后的请求上下文 */
interface AuthedRequest extends AdminRequest {
	params: Record<string, string>;
	actor: { id: number; username: string };
}

type Handler = (req: AuthedRequest) => AdminResponse;

interface Route {
	method: string;
	pattern: string[];
	/** true 时跳过管理员校验（仅用于不含敏感信息的端点，如 /api/meta） */
	public: boolean;
	handler: Handler;
}

// ---------------------------------------------------------------- 响应助手

function ok(data: unknown): AdminResponse {
	return { status: 200, body: data };
}

function created(data: unknown): AdminResponse {
	return { status: 201, body: data };
}

function fail(status: number, code: string, message: string): AdminResponse {
	return { status, body: { error: { code, message } } };
}

function isObject(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** 取非空字符串字段；缺失 / 非字符串返回 undefined */
function strField(body: Record<string, unknown>, field: string): string | undefined {
	const value = body[field];
	return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function isValidDate(value: string): boolean {
	if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) {
		return false;
	}
	const parsed = new Date(`${value}T00:00:00Z`);
	return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function csvCell(value: unknown): string {
	const text = value === null || value === undefined ? '' : String(value);
	return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

/**
 * SQLite 约束冲突（UNIQUE / PRIMARY KEY / FOREIGN KEY）判定。
 * 管理端多处「先查后写」，并发请求仍可能在 INSERT 时撞库，需就地映射为 409。
 */
function isConstraintError(error: unknown): boolean {
	return error instanceof Error && /constraint/i.test(error.message);
}

/**
 * 解析审计查询的 limit：必须是正整数，超上限时钳到 {@link AUDIT_QUERY_MAX_ROWS}
 * 并记 warn（导出上限由 SQL 保证，形同虚设的「全表加载再截断」已移除）。
 */
function parseAuditLimit(deps: AdminRouterDeps, raw: string): { value: number } | { response: AdminResponse } {
	if (!/^\d+$/.test(raw) || Number(raw) <= 0) {
		return { response: fail(400, 'limit_positive', deps.t('ui.error.limit_positive')) };
	}
	const requested = Number(raw);
	if (requested > AUDIT_QUERY_MAX_ROWS) {
		deps.logger.warn({ requested, max: AUDIT_QUERY_MAX_ROWS }, '[auth-sqlite] admin api audit limit clamped');
	}
	return { value: Math.min(requested, AUDIT_QUERY_MAX_ROWS) };
}

// ---------------------------------------------------------------- 管理员鉴权

interface AdminCheckResult {
	response?: AdminResponse;
	actor?: { id: number; username: string };
}

/**
 * 校验管理员身份，两条来源按优先级：
 *
 * 1. 宿主已验证身份（`req.remote_user`）：Bearer token 由 `@verdaccio/auth` 校验，
 *    插件只需按用户名查库确认本地账号与角色；
 * 2. Basic Auth 本地校验：Verdaccio 6 的 legacy 策略在到达本中间件前已用同一套
 *    凭据完成认证，此处再校验一次以保持行为一致，也覆盖直连客户端。
 *
 * 失败统一 401（避免账号存在性探测）；角色不足 403。
 */
function checkAdmin(deps: AdminRouterDeps, req: AdminRequest): AdminCheckResult {
	const unauthorized = (): AdminResponse => ({
		status: 401,
		headers: { 'WWW-Authenticate': 'Basic realm="auth-sqlite-admin"' },
		body: { error: { code: 'unauthorized', message: deps.t('ui.error.unauthorized') } },
	});
	const forbiddenRole = (): AdminResponse => fail(403, 'forbidden_role', deps.t('ui.error.forbidden_role'));
	// 被禁用账号：身份可信但行为受限，统一 403（remote_user 路径令牌已验，Basic 路径口令已验）
	const disabledAccount = (): AdminResponse => fail(403, 'account_disabled', deps.t('ui.error.account_disabled'));
	// 状态门禁与 npm 登录 / 包级授权同口径（resolveAccountBlock）：
	// - 锁定中按 401 处理，与「凭据错误」不可区分，不泄露账号状态；
	// - 口令过期为 403 password_expired，提示管理员先改密（改密走 user:passwd 应急通道）。
	const blockedState = (record: UserRow): AdminResponse | null => {
		if (isAccountLocked(deps.store.getLoginAttempt(record.username))) {
			deps.logger.warn({ username: record.username }, '[auth-sqlite] admin api state locked');
			return unauthorized();
		}
		const reason = resolveAccountBlock(record, deps.passwordMaxAgeDays);
		if (reason === 'disabled') {
			return disabledAccount();
		}
		if (reason === 'expired') {
			return fail(403, 'password_expired', deps.t('ui.error.password_expired'));
		}
		return null;
	};

	// --- 来源 1：宿主认证层已验过的身份 ---
	const remoteName = typeof req.remoteUser?.name === 'string' ? req.remoteUser.name : '';
	if (remoteName) {
		let record: UserRow | null;
		try {
			record = deps.store.findByUsername(remoteName);
		} catch (error) {
			deps.logger.error({ err: error, username: remoteName }, '[auth-sqlite] admin api identity lookup failed');
			return { response: fail(500, 'generic', deps.t('ui.error.generic')) };
		}
		if (!record) {
			// 令牌有效但本地无账号（可能已被删除）：与凭据错误同口径，不区分对待
			return { response: unauthorized() };
		}
		if (!isAdminRole(record.role)) {
			return { response: forbiddenRole() };
		}
		const blocked = blockedState(record);
		if (blocked) {
			return { response: blocked };
		}
		return { actor: { id: record.id, username: record.username } };
	}

	// --- 来源 2：Basic 本地校验 ---
	const header = req.authorization;
	if (!header) {
		return { response: unauthorized() };
	}
	const match = /^(\S+)\s+(.+)$/.exec(header.trim());
	if (!match || match[1].toLowerCase() !== 'basic') {
		return { response: unauthorized() };
	}
	const decoded = Buffer.from(match[2], 'base64').toString('utf8');
	const sep = decoded.indexOf(':');
	if (sep <= 0 || sep === decoded.length - 1) {
		return { response: unauthorized() };
	}
	const username = decoded.slice(0, sep);
	const password = decoded.slice(sep + 1);
	let record: UserRow | null;
	try {
		// 与 npm 登录同一套失败计数 / 锁定窗口，防止管理口被排除在防爆破之外。
		// 先确认账号存在再计数：否则可对任意不存在的用户名刷失败数，用锁定窗口探测用户名。
		const known = deps.store.findByUsername(username) !== null;
		// 仅对存在的账号取计数：不存在的用户名永远拿不到 attempt，也就无法被写入失败数
		const attempt = known ? deps.store.getLoginAttempt(username) : null;
		if (isAccountLocked(attempt)) {
			deps.logger.warn({ username }, '[auth-sqlite] admin api auth locked');
			return { response: unauthorized() };
		}
		record = deps.store.findByCredentials(username, password, deps.passwordSecret);
		if (!record) {
			if (known) {
				recordFailedAttempt(deps.store, username, attempt, {
					maxLoginFailures: deps.maxLoginFailures,
					lockoutMinutes: deps.lockoutMinutes,
				});
			} else {
				// 等成本假校验：与 npm authenticate 同口径，消除「账号存在与否」的耗时差异
				consumeDummyVerification(deps.passwordSecret, deps.passwordIterations, password);
			}
			return { response: unauthorized() };
		}
		clearStaleAttempt(deps.store, username, attempt);
	} catch (error) {
		deps.logger.error({ err: error, username }, '[auth-sqlite] admin api auth lookup failed');
		return { response: fail(500, 'generic', deps.t('ui.error.generic')) };
	}
	if (!isAdminRole(record.role)) {
		return { response: forbiddenRole() };
	}
	const blockedAfterAuth = blockedState(record);
	if (blockedAfterAuth) {
		return { response: blockedAfterAuth };
	}
	return { actor: { id: record.id, username: record.username } };
}

/** 执行处理器并兜底数据库异常（500），避免单请求打挂整个服务 */
function runHandler(deps: AdminRouterDeps, handler: Handler, req: AuthedRequest): AdminResponse {
	try {
		return handler(req);
	} catch (error) {
		deps.logger.error(
			{ err: error, path: req.path, username: req.actor.username },
			'[auth-sqlite] admin api request failed',
		);
		return fail(500, 'generic', deps.t('ui.error.generic'));
	}
}

// ---------------------------------------------------------------- 路由表

/**
 * 创建管理 API 路由核心。
 * @param deps 数据层与文案依赖
 */
export function createAdminRouter(deps: AdminRouterDeps): { handle: (req: AdminRequest) => AdminResponse } {
	const routes: Route[] = [];
	const add = (method: string, pattern: string, handler: Handler, isPublic = false): void => {
		routes.push({ method, pattern: pattern.split('/').filter(Boolean), public: isPublic, handler });
	};

	// ---- 元信息 ----
	add(
		'GET',
		'/api/meta',
		(req) =>
			ok({
				name: 'auth-sqlite',
				locale: deps.locale,
				locales: deps.locales,
				allow_registration: deps.allowRegistration,
				login: true,
				messages: deps.messages,
				// 公开端点也注入占位 actor，保证结构一致（空串表示未登录）
				actor: req.actor.username,
			}),
		true,
	);

	// ---- 文案目录（需管理员身份；公开 meta 只暴露当前语言） ----
	add('GET', '/api/messages', () => ok(deps.catalog));

	// ---- 用户 ----
	add('GET', '/api/users', () => ok(deps.store.listUsers()));

	add('POST', '/api/users', (req) => {
		if (!isObject(req.body)) {
			return fail(400, 'invalid_body', deps.t('ui.error.invalid_body'));
		}
		const username = strField(req.body, 'username');
		const password = strField(req.body, 'password');
		if (username === undefined) {
			return fail(400, 'missing_field', deps.t('ui.error.missing_field', { field: 'username' }));
		}
		if (password === undefined) {
			return fail(400, 'missing_field', deps.t('ui.error.missing_field', { field: 'password' }));
		}
		const rawRole = req.body.role;
		const role = rawRole === undefined ? 'user' : strField(req.body, 'role');
		if (rawRole !== undefined && (role === undefined || (role !== 'admin' && role !== 'user'))) {
			return fail(400, 'invalid_field', deps.t('ui.error.invalid_field', { field: 'role' }));
		}
		const check = checkPassword(password, deps.passwordPolicy);
		if (!check.ok) {
			return fail(
				400,
				'policy',
				deps.t('ui.error.policy', { reasons: describePasswordIssues(deps.t, check.issues) }),
			);
		}
		if (deps.store.findByUsername(username)) {
			return fail(409, 'conflict', deps.t('ui.error.conflict', { what: username }));
		}
		let user: UserRow;
		try {
			user = deps.store.createUser({
				username,
				password: hashPassword(password, deps.passwordSecret, deps.passwordIterations),
				role,
			});
		} catch (error) {
			// 并发同名注册绕过上面的存在性检查时，唯一索引仍会拦下
			if (isConstraintError(error)) {
				return fail(409, 'conflict', deps.t('ui.error.conflict', { what: username }));
			}
			throw error;
		}
		deps.audit('admin.user.created', { username, detail: { role: user.role } });
		// 响应与 GET /api/users 同口径，只回传非敏感字段，避免带出口令哈希
		return created({
			id: user.id,
			username: user.username,
			role: user.role,
			disabled_at: user.disabled_at ?? null,
			created_at: user.created_at,
		});
	});

	add('POST', '/api/users/:username/password', (req) => {
		if (!isObject(req.body)) {
			return fail(400, 'invalid_body', deps.t('ui.error.invalid_body'));
		}
		const password = strField(req.body, 'password');
		if (password === undefined) {
			return fail(400, 'missing_field', deps.t('ui.error.missing_field', { field: 'password' }));
		}
		const record = deps.store.findByUsername(req.params.username);
		if (!record) {
			return fail(404, 'not_found', deps.t('ui.error.not_found', { what: req.params.username }));
		}
		const check = checkPassword(password, deps.passwordPolicy);
		if (!check.ok) {
			return fail(
				400,
				'policy',
				deps.t('ui.error.policy', { reasons: describePasswordIssues(deps.t, check.issues) }),
			);
		}
		deps.store.updatePassword(record.id, hashPassword(password, deps.passwordSecret, deps.passwordIterations));
		deps.audit('admin.password.reset', { username: record.username });
		return ok({ username: record.username });
	});

	add('POST', '/api/users/:username/role', (req) => {
		if (!isObject(req.body)) {
			return fail(400, 'invalid_body', deps.t('ui.error.invalid_body'));
		}
		const role = strField(req.body, 'role');
		if (role === undefined) {
			return fail(400, 'missing_field', deps.t('ui.error.missing_field', { field: 'role' }));
		}
		if (role !== 'admin' && role !== 'user') {
			return fail(400, 'invalid_field', deps.t('ui.error.invalid_field', { field: 'role' }));
		}
		const record = deps.store.findByUsername(req.params.username);
		if (!record) {
			return fail(404, 'not_found', deps.t('ui.error.not_found', { what: req.params.username }));
		}
		if (role !== 'admin' && deps.store.isLastEnabledAdmin(record)) {
			return fail(400, 'last_admin', deps.t('ui.error.last_admin'));
		}
		deps.store.updateRole(record.id, role);
		deps.audit('admin.role.updated', { username: record.username, detail: { role } });
		return ok({ username: record.username, role });
	});

	const setUserDisabled =
		(disabled: boolean) =>
		(req: AuthedRequest): AdminResponse => {
			const record = deps.store.findByUsername(req.params.username);
			if (!record) {
				return fail(404, 'not_found', deps.t('ui.error.not_found', { what: req.params.username }));
			}
			if (disabled) {
				// 与降级/删除同族的保护：不允许把「启用中的管理员」清零，否则无人可救回
				if (deps.store.isLastEnabledAdmin(record)) {
					return fail(400, 'last_admin_disable', deps.t('ui.error.last_admin_disable'));
				}
				const disabledAt = new Date().toISOString();
				deps.store.setDisabled(record.id, disabledAt);
				deps.audit('admin.user.disabled', { username: record.username });
				return ok({ username: record.username, disabled_at: disabledAt });
			}
			deps.store.setDisabled(record.id, null);
			deps.audit('admin.user.enabled', { username: record.username });
			return ok({ username: record.username, disabled_at: null });
		};

	add('POST', '/api/users/:username/disable', setUserDisabled(true));
	add('POST', '/api/users/:username/enable', setUserDisabled(false));

	add('DELETE', '/api/users/:username', (req) => {
		const record = deps.store.findByUsername(req.params.username);
		if (!record) {
			return fail(404, 'not_found', deps.t('ui.error.not_found', { what: req.params.username }));
		}
		if (deps.store.isLastEnabledAdmin(record)) {
			return fail(400, 'last_admin', deps.t('ui.error.last_admin'));
		}
		const owned = deps.store.ownedGroupCount(record.id);
		if (owned > 0) {
			return fail(400, 'owns_groups', deps.t('ui.error.owns_groups', { name: record.username, count: owned }));
		}
		deps.store.deleteUserCascade(record.id);
		deps.audit('admin.user.deleted', { username: record.username });
		return ok({ username: record.username });
	});

	// ---- 分组 ----
	add('GET', '/api/groups', () =>
		ok(
			deps.store.listGroups().map((group) => ({
				...group,
				disabled: Boolean(group.disabled),
				members: deps.store.groupMembers(group.id),
			})),
		),
	);

	add('POST', '/api/groups', (req) => {
		if (!isObject(req.body)) {
			return fail(400, 'invalid_body', deps.t('ui.error.invalid_body'));
		}
		const name = strField(req.body, 'name');
		if (name === undefined) {
			return fail(400, 'missing_field', deps.t('ui.error.missing_field', { field: 'name' }));
		}
		if (deps.store.findGroupByName(name)) {
			return fail(409, 'conflict', deps.t('ui.error.conflict', { what: name }));
		}
		let group: ReturnType<SqliteStore['createGroup']>;
		try {
			group = deps.store.createGroup(name, req.actor.id);
		} catch (error) {
			if (isConstraintError(error)) {
				return fail(409, 'conflict', deps.t('ui.error.conflict', { what: name }));
			}
			throw error;
		}
		deps.audit('admin.group.created', { detail: { group: name, owner: req.actor.username } });
		return created({ ...group, disabled: Boolean(group.disabled), members: [] });
	});

	add('PATCH', '/api/groups/:name', (req) => {
		if (!isObject(req.body)) {
			return fail(400, 'invalid_body', deps.t('ui.error.invalid_body'));
		}
		const nextName = strField(req.body, 'name');
		if (nextName === undefined) {
			return fail(400, 'missing_field', deps.t('ui.error.missing_field', { field: 'name' }));
		}
		const group = deps.store.findGroupByName(req.params.name);
		if (!group) {
			return fail(404, 'not_found', deps.t('ui.error.not_found', { what: req.params.name }));
		}
		if (nextName !== group.name && deps.store.findGroupByName(nextName)) {
			return fail(409, 'conflict', deps.t('ui.error.conflict', { what: nextName }));
		}
		try {
			deps.store.renameGroup(group.id, nextName);
		} catch (error) {
			// 并发改名撞同名唯一索引
			if (isConstraintError(error)) {
				return fail(409, 'conflict', deps.t('ui.error.conflict', { what: nextName }));
			}
			throw error;
		}
		deps.audit('admin.group.renamed', { detail: { from: group.name, to: nextName } });
		return ok({ name: nextName });
	});

	add('DELETE', '/api/groups/:name', (req) => {
		const group = deps.store.findGroupByName(req.params.name);
		if (!group) {
			return fail(404, 'not_found', deps.t('ui.error.not_found', { what: req.params.name }));
		}
		deps.store.deleteGroupCascade(group.id);
		deps.audit('admin.group.deleted', { detail: { group: group.name } });
		return ok({ name: group.name });
	});

	add('POST', '/api/groups/:name/members', (req) => {
		if (!isObject(req.body)) {
			return fail(400, 'invalid_body', deps.t('ui.error.invalid_body'));
		}
		const username = strField(req.body, 'username');
		if (username === undefined) {
			return fail(400, 'missing_field', deps.t('ui.error.missing_field', { field: 'username' }));
		}
		const group = deps.store.findGroupByName(req.params.name);
		if (!group) {
			return fail(404, 'not_found', deps.t('ui.error.not_found', { what: req.params.name }));
		}
		const user = deps.store.findByUsername(username);
		if (!user) {
			return fail(404, 'not_found', deps.t('ui.error.not_found', { what: username }));
		}
		try {
			deps.store.addGroupMember(group.id, user.id);
		} catch (error) {
			if (isConstraintError(error)) {
				return fail(409, 'conflict', deps.t('ui.error.conflict', { what: username }));
			}
			throw error;
		}
		deps.audit('admin.group.member_added', { username, detail: { group: group.name } });
		return created({ group: group.name, username });
	});

	add('DELETE', '/api/groups/:name/members/:username', (req) => {
		const group = deps.store.findGroupByName(req.params.name);
		if (!group) {
			return fail(404, 'not_found', deps.t('ui.error.not_found', { what: req.params.name }));
		}
		const user = deps.store.findByUsername(req.params.username);
		if (!user) {
			return fail(404, 'not_found', deps.t('ui.error.not_found', { what: req.params.username }));
		}
		deps.store.removeGroupMember(group.id, user.id);
		deps.audit('admin.group.member_removed', { username: user.username, detail: { group: group.name } });
		return ok({ group: group.name, username: user.username });
	});

	// ---- 包授权 ----
	add('GET', '/api/grants', (req) => ok(deps.store.listPackageGrants(req.query.package)));

	add('PUT', '/api/grants', (req) => {
		if (!isObject(req.body)) {
			return fail(400, 'invalid_body', deps.t('ui.error.invalid_body'));
		}
		const packageName = strField(req.body, 'package');
		const spec = strField(req.body, 'target');
		if (packageName === undefined) {
			return fail(400, 'missing_field', deps.t('ui.error.missing_field', { field: 'package' }));
		}
		if (spec === undefined) {
			return fail(400, 'missing_field', deps.t('ui.error.missing_field', { field: 'target' }));
		}
		const resolved = resolveGrantTarget(deps.store, deps.t, spec);
		if ('status' in resolved) {
			return fail(resolved.status, resolved.code, resolved.message);
		}
		const packageId = deps.store.registerPackage(packageName);
		try {
			if ('userId' in resolved) {
				deps.store.grantPackageToUser(packageId, resolved.userId);
			} else {
				deps.store.grantPackageToGroup(packageId, resolved.groupId);
			}
		} catch (error) {
			// 并发重复授权撞 (package_id, user_id) / (package_id, group_id) 唯一索引
			if (isConstraintError(error)) {
				return fail(409, 'conflict', deps.t('ui.error.conflict', { what: spec }));
			}
			throw error;
		}
		deps.audit('admin.grant.added', { packageName, detail: { target: spec } });
		return ok({ package: packageName, target: spec });
	});

	add('DELETE', '/api/grants', (req) => {
		if (!isObject(req.body)) {
			return fail(400, 'invalid_body', deps.t('ui.error.invalid_body'));
		}
		const packageName = strField(req.body, 'package');
		const spec = strField(req.body, 'target');
		if (packageName === undefined) {
			return fail(400, 'missing_field', deps.t('ui.error.missing_field', { field: 'package' }));
		}
		if (spec === undefined) {
			return fail(400, 'missing_field', deps.t('ui.error.missing_field', { field: 'target' }));
		}
		const resolved = resolveGrantTarget(deps.store, deps.t, spec);
		if ('status' in resolved) {
			return fail(resolved.status, resolved.code, resolved.message);
		}
		const pkg = deps.store.findPackageByName(packageName);
		if (!pkg) {
			return fail(404, 'not_found', deps.t('ui.error.not_found', { what: packageName }));
		}
		if ('userId' in resolved) {
			deps.store.revokePackageFromUser(pkg.id, resolved.userId);
		} else {
			deps.store.revokePackageFromGroup(pkg.id, resolved.groupId);
		}
		deps.audit('admin.grant.revoked', { packageName, detail: { target: spec } });
		return ok({ package: packageName, target: spec });
	});

	// ---- 邀请码 ----
	add('GET', '/api/invites', () => ok(deps.store.listInvites()));

	add('POST', '/api/invites', (req) => {
		if (!isObject(req.body)) {
			return fail(400, 'invalid_body', deps.t('ui.error.invalid_body'));
		}
		const note = strField(req.body, 'note');
		const expiresInDays = req.body.expires_in;
		if (expiresInDays !== undefined) {
			if (typeof expiresInDays !== 'number' || !Number.isFinite(expiresInDays) || expiresInDays <= 0) {
				return fail(400, 'expires_invalid', deps.t('ui.error.expires_invalid'));
			}
		}
		const expiresAt =
			typeof expiresInDays === 'number' ? new Date(Date.now() + expiresInDays * 86_400_000) : undefined;
		const invite = deps.store.createInvite(randomBytes(9).toString('base64url'), req.actor.id, {
			note,
			expiresAt,
		});
		deps.audit('admin.invite.created', { detail: { code: invite.code } });
		return created(invite);
	});

	add('DELETE', '/api/invites/:code', (req) => {
		if (!deps.store.revokeInvite(req.params.code)) {
			return fail(404, 'not_found', deps.t('ui.error.not_found', { what: req.params.code }));
		}
		deps.audit('admin.invite.revoked', { detail: { code: req.params.code } });
		return ok({ code: req.params.code });
	});

	// ---- 审计 ----
	add('GET', '/api/audit', (req) => {
		const parsed = parseAuditLimit(deps, req.query.limit ?? '50');
		if ('response' in parsed) {
			return parsed.response;
		}
		// 上限截断而非报错：调用方（管理台）只关心「最近的若干条」
		return ok(deps.store.listAuditEvents(parsed.value));
	});

	add('GET', '/api/audit/export', (req) => {
		const format = req.query.format ?? 'json';
		if (format !== 'json' && format !== 'csv') {
			return fail(400, 'format_invalid', deps.t('ui.error.format_invalid', { format }));
		}
		const parsed = parseAuditLimit(deps, req.query.limit ?? String(AUDIT_QUERY_MAX_ROWS));
		if ('response' in parsed) {
			return parsed.response;
		}
		// SQL 层直接取「最近 limit 条」（倒序取、翻回升序），不再全表加载后切片
		const events = deps.store.listRecentAuditEvents(parsed.value);
		if (format === 'csv') {
			const header = ['id', 'event', 'username', 'package', 'detail', 'created_at'];
			const lines = events.map((row) =>
				[row.id, row.event, row.username, row.package, row.detail, row.created_at].map(csvCell).join(','),
			);
			return {
				status: 200,
				text: [header.join(','), ...lines].join('\r\n'),
				contentType: 'text/csv; charset=utf-8',
				headers: { 'Content-Disposition': 'attachment; filename="audit.csv"' },
			};
		}
		return {
			status: 200,
			text: JSON.stringify(events),
			contentType: 'application/json; charset=utf-8',
			headers: { 'Content-Disposition': 'attachment; filename="audit.json"' },
		};
	});

	add('POST', '/api/audit/prune', (req) => {
		if (!isObject(req.body)) {
			return fail(400, 'invalid_body', deps.t('ui.error.invalid_body'));
		}
		const before = strField(req.body, 'before');
		if (before === undefined || !isValidDate(before)) {
			return fail(400, 'before_required', deps.t('ui.error.before_required'));
		}
		const deleted = deps.store.deleteAuditEventsBefore(before);
		deps.audit('admin.audit.pruned', { detail: { before, deleted } });
		return ok({ before, deleted });
	});

	// ---- 安全总览 ----
	add('GET', '/api/security', () =>
		ok({
			users: deps.store.countUsers(),
			admins: deps.store.countAdmins(),
			locked: deps.store.lockedAccounts(),
		}),
	);

	// ---------------------------------------------------------------- 匹配与分发

	const match = (req: AdminRequest): { route: Route; params: Record<string, string> } | null => {
		const segments = req.path.split('/').filter(Boolean);
		for (const route of routes) {
			if (route.method !== req.method || route.pattern.length !== segments.length) {
				continue;
			}
			const params: Record<string, string> = {};
			let matched = true;
			for (let i = 0; i < route.pattern.length; i++) {
				const part = route.pattern[i];
				if (part.startsWith(':')) {
					try {
						params[part.slice(1)] = decodeURIComponent(segments[i]);
					} catch {
						// 非法百分号编码：视为不匹配，交由 404 处理
						matched = false;
						break;
					}
				} else if (part !== segments[i]) {
					matched = false;
					break;
				}
			}
			if (matched) {
				return { route, params };
			}
		}
		return null;
	};

	return {
		handle: (req: AdminRequest): AdminResponse => {
			const found = match(req);
			if (!found) {
				// 管理根路径访问：静态中间件已接管页面，这里仅作直连 API 根的兜底提示
				if (req.path === '/' && (req.accept ?? '').includes('text/html')) {
					return {
						status: 200,
						text:
							'<!DOCTYPE html><html><head><meta charset="utf-8"><title>auth-sqlite</title></head>' +
							`<body><h1>${deps.t('ui.title')}</h1><p>${deps.t('ui.page.missing_theme')}</p>` +
							`<p>${deps.t('ui.page.api_ready')}</p></body></html>`,
						contentType: 'text/html; charset=utf-8',
					};
				}
				return fail(404, 'not_found', deps.t('ui.error.not_found', { what: req.path }));
			}
			if (!found.route.public) {
				const check = checkAdmin(deps, req);
				if (check.response || !check.actor) {
					return check.response as AdminResponse;
				}
				return runHandler(deps, found.route.handler, { ...req, params: found.params, actor: check.actor });
			}
			return runHandler(deps, found.route.handler, {
				...req,
				params: found.params,
				actor: { id: 0, username: '' },
			});
		},
	};
}

/**
 * 把路由核心桥接为 Express 中间件：解析 query/path、透传 body 与 Authorization 头，
 * 并按响应类型写出 JSON 或文本。可直接挂在 app.use(ADMIN_MOUNT_PATH, ...) 下。
 */
export function toExpressMiddleware(
	handle: (req: AdminRequest) => AdminResponse,
): (req: import('express').Request, res: import('express').Response) => void {
	return (req, res) => {
		let pathname = req.url ?? '/';
		let query: Record<string, string> = {};
		try {
			const url = new URL(req.url ?? '/', 'http://localhost');
			pathname = url.pathname;
			query = Object.fromEntries(url.searchParams.entries());
		} catch {
			// 保留原始 url 作为路径，交由路由层判定
		}
		pathname = pathname.replace(/\/+$/, '') || '/';
		const response = handle({
			method: String(req.method ?? 'GET').toUpperCase(),
			path: pathname,
			query,
			body: req.body,
			authorization: req.headers?.authorization,
			accept: req.headers?.accept,
			// 由 @verdaccio/auth 的 JWT/legacy 中间件写入；未认证时为匿名对象或 undefined
			remoteUser: (req as { remote_user?: AdminRequest['remoteUser'] }).remote_user ?? null,
		});
		for (const [key, value] of Object.entries(response.headers ?? {})) {
			res.setHeader(key, value);
		}
		if (response.text !== undefined) {
			res.status(response.status);
			res.setHeader('Content-Type', response.contentType ?? 'text/plain; charset=utf-8');
			res.send(response.text);
			return;
		}
		res.status(response.status).json(response.body);
	};
}
