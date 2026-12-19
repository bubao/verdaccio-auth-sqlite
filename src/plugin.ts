import {
	PluginOptions,
	AuthAccessCallback,
	AuthCallback,
	IPluginAuth,
	IPluginMiddleware,
	RemoteUser,
	Logger,
} from '@verdaccio/types';
import { CustomConfig, AuthPluginPackage, PluginInitConfig } from '../types/index';
import { SqliteStore } from './db';
import type { PasswordPolicy } from './password';
import type { Locale, MessageCatalog, Translator } from './i18n';
import { PLUGIN_KEY } from './constants';
import { createPluginContext } from './config';
import { createAuthService, type AuditFields, type AuthService } from './auth';
import { registerAdminApi } from './admin/mount';

export { PLUGIN_KEY };

/**
 * Custom Verdaccio Authenticate Plugin.
 *
 * 账号、分组与包授权关系保存在 SQLite（通过 better-sqlite3 直连访问），
 * 实现 IPluginAuth / IPluginMiddleware，由 Verdaccio 加载插件时实例化。
 * 数据库地址唯一来源是配置里的 `url`，打开时自动执行幂等 DDL，空库无需初始化。
 *
 * 职责划分：
 * - `config.ts`：配置解析、语言目录加载与翻译器准备；
 * - `auth/`：authenticate / allow_* / adduser / changePassword 的具体实现；
 * - `admin/mount.ts`：管理 REST API 与控制台前端挂载（同一 `/admin-sqlite` 前缀）。
 */
export default class AuthSqlitePlugin implements IPluginAuth<CustomConfig>, IPluginMiddleware<CustomConfig> {
	/** Verdaccio 注入的日志器 */
	public logger: Logger;
	/** SQLite 数据访问层 */
	private store: SqliteStore;
	/**
	 * 认证/授权/账号回调服务（延迟构建）。
	 *
	 * 各回调闭包在调用时才读取 `this.store`，因此测试可以在构造后替换
	 * `plugin.store` 注入内存 mock（见 __tests__/index.test.ts 的 createPlugin）；
	 * 若在构造时固化服务对象，该注入契约会失效。
	 */
	private get auth(): AuthService {
		return createAuthService({
			store: this.store,
			logger: this.logger,
			t: this.t,
			passwordSecret: this.password_secret,
			passwordIterations: this.password_iterations,
			allowRegistration: this.allow_registration,
			maxLoginFailures: this.max_login_failures,
			lockoutMinutes: this.lockout_minutes,
			passwordMaxAgeDays: this.password_max_age_days,
			passwordPolicy: this.password_policy,
			defaultPolicy: this.default_policy,
			audit: (event, fields) => this.safeAudit(event, fields),
		});
	}
	/** PBKDF2 pepper；为空时仍按每账号随机盐哈希 */
	private password_secret: string;
	/** PBKDF2 迭代数（配置 password_iterations，默认 10000） */
	private password_iterations: number;
	/** 是否允许远程自助注册（npm adduser），默认 true */
	private allow_registration: boolean;
	/** 连续认证失败达到该次数后临时锁定；0 表示关闭 */
	private max_login_failures: number;
	/** 锁定时长（分钟） */
	private lockout_minutes: number;
	/** 是否写入审计事件（audit_events 表） */
	private audit_enabled: boolean;
	/** 密码强度策略；未配置的项不校验 */
	private password_policy: PasswordPolicy;
	/** 口令最大有效期（天）；0 表示永不过期 */
	private password_max_age_days: number;
	/** 未命中任何包授权登记时的默认策略：allow / deny */
	private default_policy: 'allow' | 'deny';
	/** 是否在 Verdaccio 上挂载管理 REST API（middlewares.auth-sqlite.enabled，默认 true） */
	private middleware_enabled: boolean;
	/** 界面语言（来自配置 locale，缺省 zh-CN） */
	private readonly locale: Locale;
	/** 翻译函数（与 locale 绑定） */
	private readonly t: Translator;
	/** 实例级消息目录（locale_dir 加载结果，供管理台拉取文案） */
	private readonly catalog: MessageCatalog;

	/**
	 * 解析插件配置并打开数据库（必要时自动建表）。
	 * @param config verdaccio 配置对象
	 * @param options 插件运行选项（logger 等）
	 * @throws 缺少 "auth.auth-sqlite.url" 配置或数据库无法打开时抛出 Error
	 */
	public constructor(config: PluginInitConfig, options: PluginOptions<CustomConfig>) {
		this.logger = options.logger;
		// 第二参数携带全量配置（v6/v7 一致）；v7 的第一参数只含插件自身子段。
		const context = createPluginContext(config, options.config);
		// 未知文案键（拼错）只在显式开启 locale_check=warn 时逐条告警；error 级别已在构造前抛错
		for (const warning of context.localeWarnings) {
			this.logger.warn(`[${PLUGIN_KEY}] ${warning}`);
		}
		this.t = context.t;
		this.locale = context.locale;
		this.catalog = context.catalog;
		this.password_secret = context.config.passwordSecret;
		this.password_iterations = context.config.passwordIterations;
		this.allow_registration = context.config.allowRegistration;
		this.max_login_failures = context.config.maxLoginFailures;
		this.lockout_minutes = context.config.lockoutMinutes;
		this.audit_enabled = context.config.auditEnabled;
		this.password_policy = context.config.passwordPolicy;
		this.password_max_age_days = context.config.passwordMaxAgeDays;
		this.default_policy = context.config.defaultPolicy;
		this.middleware_enabled = context.config.middlewareEnabled;
		this.store = new SqliteStore(context.config.url);
	}

	/**
	 * 写审计事件（开关关闭或写库失败均不影响主流程）。
	 * @param event 事件名
	 * @param fields 用户名、包名与附加详情
	 */
	private safeAudit(event: string, fields: AuditFields): void {
		if (!this.audit_enabled) {
			return;
		}
		try {
			this.store.recordAuditEvent(event, fields);
		} catch (error) {
			this.logger.error({ error, event }, `[${PLUGIN_KEY}] ${this.t('log.audit.failed', { event })}`);
		}
	}

	/**
	 * 每次访问请求时触发，委托给认证服务的授权实现。
	 * @param user 已认证用户（匿名时为空）
	 * @param pkg 运行时传入的包描述
	 * @param cb 结果回调：放行回传 (null, true)，拒绝回传 (Error, false)
	 */
	public async allow_access(user: RemoteUser, pkg: AuthPluginPackage, cb: AuthAccessCallback): Promise<void> {
		this.auth.authorize(user, pkg, cb);
	}

	/**
	 * 每次发布请求时触发，委托给认证服务的授权实现。
	 * @param user 已认证用户（匿名时为空）
	 * @param pkg 运行时传入的包描述
	 * @param cb 结果回调：放行回传 (null, true)，拒绝回传 (Error, false)
	 */
	public async allow_publish(user: RemoteUser, pkg: AuthPluginPackage, cb: AuthAccessCallback): Promise<void> {
		this.auth.authorize(user, pkg, cb);
	}

	/**
	 * 每次取消发布请求时触发，委托给认证服务的授权实现。
	 * @param user 已认证用户（匿名时为空）
	 * @param pkg 运行时传入的包描述
	 * @param cb 结果回调：放行回传 (null, true)，拒绝回传 (Error, false)
	 */
	public async allow_unpublish(user: RemoteUser, pkg: AuthPluginPackage, cb: AuthAccessCallback): Promise<void> {
		this.auth.authorize(user, pkg, cb);
	}

	/**
	 * 校验用户口令，成功时返回其所在分组名列表。
	 * @param username 登录用户名
	 * @param password 明文口令，与库中哈希比对
	 * @param cb 结果回调：成功回传 (null, groups)，失败回传 (Error, false)
	 */
	public async authenticate(username: string, password: string, cb: AuthCallback): Promise<void> {
		this.auth.authenticate(username, password, cb);
	}

	/**
	 * 注册用户（已存在同名用户时失败；角色固定为普通用户）。
	 * @param user 用户名
	 * @param password 明文口令，按 password_secret 哈希后存储
	 * @param cb 结果回调：成功回传 (null, true)，失败回传 (Error, false)
	 */
	public async adduser(user: string, password: string, cb: AuthCallback): Promise<void> {
		this.auth.adduser(user, password, cb);
	}

	/**
	 * 修改口令：先校验旧口令，再写入新口令。
	 * @param user 用户名
	 * @param password 旧口令
	 * @param newPassword 新口令
	 * @param cb 结果回调：成功回传 (null, true)，失败回传 (Error, false)
	 */
	public async changePassword(user: string, password: string, newPassword: string, cb: AuthCallback): Promise<void> {
		this.auth.changePassword(user, password, newPassword, cb);
	}

	/**
	 * 挂载管理 REST API（Verdaccio middleware 插件入口）。
	 *
	 * 由配置 `middlewares.auth-sqlite.enabled`（默认 true）控制；数据层复用本实例的
	 * SqliteStore，鉴权走 Basic Auth + 管理员角色校验；`/api/*` 为 REST API，其余路径
	 * 直接返回包内 `static/` 的控制台页面（不占用 Verdaccio theme 槽位）。
	 * 挂在 app.use('/admin-sqlite') 下，与 Verdaccio web/API 路由无冲突。
	 * @param app Verdaccio Express 应用（仅用到 use(path, handler)）
	 */
	public register_middlewares(app: { use: (path: string, handler: unknown) => unknown }): void {
		registerAdminApi(app, {
			store: this.store,
			logger: this.logger,
			t: this.t,
			passwordSecret: this.password_secret,
			passwordIterations: this.password_iterations,
			passwordPolicy: this.password_policy,
			allowRegistration: this.allow_registration,
			maxLoginFailures: this.max_login_failures,
			lockoutMinutes: this.lockout_minutes,
			passwordMaxAgeDays: this.password_max_age_days,
			locale: this.locale,
			catalog: this.catalog,
			enabled: this.middleware_enabled,
			audit: (event, fields) => this.safeAudit(event, fields),
		});
	}
}
