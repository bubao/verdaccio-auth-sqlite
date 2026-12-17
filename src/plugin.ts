import {
	PluginOptions,
	AuthAccessCallback,
	AuthCallback,
	IPluginAuth,
	RemoteUser,
	Logger,
} from '@verdaccio/types';
import { getInternalError } from '@verdaccio/commons-api';
import { CustomConfig, AuthSqliteConfig, AuthPluginPackage } from '../types/index';
import { SqliteStore, UserRow } from './db';
import { hashPassword } from './password';

/**
 * verdaccio.yaml 中 auth 段使用的插件名（auth.auth-sqlite）。
 */
export const PLUGIN_KEY = 'auth-sqlite';

/**
 * verdaccio 运行时对 adduser/changePassword 成功回传 true，而 AuthCallback 只声明了 string[] | false。
 * @param cb 认证结果回调
 */
function succeed(cb: AuthCallback): void {
	cb(null, true as unknown as string[]);
}

/**
 * Custom Verdaccio Authenticate Plugin.
 *
 * 账号、分组与包授权关系保存在 SQLite（通过 better-sqlite3 直连访问），
 * 实现 IPluginAuth 接口，由 Verdaccio 加载插件时实例化。
 * 数据库地址唯一来源是配置里的 `url`，打开时自动执行幂等 DDL，
 * 空库无需任何初始化步骤即可直接使用。
 */
export default class AuthSqlitePlugin implements IPluginAuth<CustomConfig> {
	/** Verdaccio 注入的日志器 */
	public logger: Logger;
	/** SQLite 数据访问层 */
	private store: SqliteStore;
	/** PBKDF2 盐值；为空表示明文存储口令（仅限测试环境） */
	private password_secret: string;
	/** 是否允许远程自助注册（npm adduser），默认 true */
	private allow_registration: boolean;
	/** 连续认证失败达到该次数后临时锁定；0 表示关闭 */
	private max_login_failures: number;
	/** 锁定时长（分钟） */
	private lockout_minutes: number;
	/** 是否写入审计事件（audit_events 表） */
	private audit_enabled: boolean;

	/**
	 * 解析插件配置并打开数据库（必要时自动建表）。
	 * @param config verdaccio 配置对象
	 * @param options 插件运行选项（logger 等）
	 * @throws 缺少 "auth.auth-sqlite.url" 配置或数据库无法打开时抛出 Error
	 */
	public constructor(config: CustomConfig, options: PluginOptions<CustomConfig>) {
		this.logger = options.logger;
		const authConfig = this.resolveConfig(config);
		this.password_secret = authConfig.password_secret ?? '';
		this.allow_registration = authConfig.allow_registration ?? true;
		this.max_login_failures = authConfig.max_login_failures ?? 5;
		this.lockout_minutes = authConfig.lockout_minutes ?? 15;
		this.audit_enabled = authConfig.audit_enabled ?? true;
		this.store = new SqliteStore(authConfig.url);
	}

	/**
	 * 从 verdaccio 配置中提取并校验本插件的配置。
	 * @param config verdaccio 配置对象
	 * @returns 校验后的插件配置
	 * @throws 缺少 "auth.auth-sqlite.url" 配置时抛出 Error
	 */
	private resolveConfig(config: CustomConfig): AuthSqliteConfig {
		const authConfig = config?.auth?.[PLUGIN_KEY];
		if (!authConfig || typeof authConfig.url !== 'string' || authConfig.url.length === 0) {
			throw new Error(`[${PLUGIN_KEY}] missing required config "auth.${PLUGIN_KEY}.url"`);
		}
		return authConfig;
	}

	/**
	 * 写审计事件（开关关闭或写库失败均不影响主流程）。
	 * @param event 事件名
	 * @param fields 用户名、包名与附加详情
	 */
	private safeAudit(
		event: string,
		fields: { username?: string; packageName?: string; detail?: Record<string, unknown> },
	): void {
		if (!this.audit_enabled) {
			return;
		}
		try {
			this.store.recordAuditEvent(event, fields);
		} catch (error) {
			this.logger.error({ error, event }, `[${PLUGIN_KEY}] failed to write audit event ${event}`);
		}
	}

	/**
	 * 按用户名 + 口令哈希查找用户。
	 * @param username 登录用户名
	 * @param password 明文口令，内部先哈希再与库中记录比对
	 * @returns 匹配的用户记录；用户不存在或口令错误时返回 null
	 */
	private findUser(username: string, password: string): UserRow | null {
		return this.store.findByCredentials(username, hashPassword(password, this.password_secret));
	}

	/**
	 * 每次访问请求时触发，委托给 {@link authorize} 做包级授权。
	 * @param user 已认证用户（匿名时为空）
	 * @param pkg 运行时传入的包描述
	 * @param cb 结果回调：放行回传 (null, true)，拒绝回传 (Error, false)
	 */
	public async allow_access(user: RemoteUser, pkg: AuthPluginPackage, cb: AuthAccessCallback): Promise<void> {
		await this.authorize(user, pkg, cb);
	}

	/**
	 * 每次发布请求时触发，委托给 {@link authorize} 做包级授权。
	 * @param user 已认证用户（匿名时为空）
	 * @param pkg 运行时传入的包描述
	 * @param cb 结果回调：放行回传 (null, true)，拒绝回传 (Error, false)
	 */
	public async allow_publish(user: RemoteUser, pkg: AuthPluginPackage, cb: AuthAccessCallback): Promise<void> {
		await this.authorize(user, pkg, cb);
	}

	/**
	 * 每次取消发布请求时触发，委托给 {@link authorize} 做包级授权。
	 * @param user 已认证用户（匿名时为空）
	 * @param pkg 运行时传入的包描述
	 * @param cb 结果回调：放行回传 (null, true)，拒绝回传 (Error, false)
	 */
	public async allow_unpublish(user: RemoteUser, pkg: AuthPluginPackage, cb: AuthAccessCallback): Promise<void> {
		await this.authorize(user, pkg, cb);
	}

	/**
	 * 包级授权的公共实现，供 allow_access / allow_publish / allow_unpublish 复用。
	 * @param user 已认证用户（匿名时为空，直接拒绝）
	 * @param pkg 运行时传入的包描述
	 * @param cb 结果回调：放行回传 (null, true)，拒绝回传 (Error, false)
	 */
	private async authorize(user: RemoteUser, pkg: AuthPluginPackage, cb: AuthAccessCallback): Promise<void> {
		if (!user?.name) {
			this.logger.warn({ pkg: pkg?.name }, `[${PLUGIN_KEY}] anonymous access denied for @{pkg}`);
			cb(getInternalError('error, try again'), false);
			return;
		}
		try {
			const record = this.store.findByUsername(user.name);
			const granted = record ? this.store.isPackageGranted(record, pkg?.name ?? '') : false;
			if (granted) {
				cb(null, true);
				return;
			}
			this.logger.warn(
				{ username: user.name, pkg: pkg?.name },
				`[${PLUGIN_KEY}] @{username} is not allowed to access @{pkg}`,
			);
			this.safeAudit('access.denied', { username: user.name, packageName: pkg?.name ?? '' });
			cb(getInternalError('error, try again'), false);
		} catch (error) {
			this.logger.error(
				{ error, username: user.name, pkg: pkg?.name },
				`[${PLUGIN_KEY}] authorization failed for @{username}`,
			);
			cb(getInternalError('error, try again'), false);
		}
	}

	/**
	 * 校验用户口令，成功时通过回调返回其所在分组名列表。
	 * @param username 登录用户名
	 * @param password 明文口令，与库中哈希比对
	 * @param cb 结果回调：成功回传 (null, groups)，失败回传 (Error, false)
	 */
	public async authenticate(username: string, password: string, cb: AuthCallback): Promise<void> {
		try {
			// 仅对存在的账号计数，避免攻击者利用锁定窗口探测用户名是否存在
			const record = this.store.findByUsername(username);
			if (!record) {
				this.logger.debug({ username }, `[${PLUGIN_KEY}] @{username} not found`);
				cb(getInternalError('error, try again'), false);
				return;
			}
			const attempt = this.store.getLoginAttempt(username);
			if (attempt?.locked_until && attempt.locked_until > Date.now()) {
				this.logger.warn({ username }, `[${PLUGIN_KEY}] @{username} is temporarily locked`);
				this.safeAudit('auth.locked', { username });
				cb(getInternalError('error, try again'), false);
				return;
			}
			const user = this.findUser(username, password);
			if (!user) {
				const fails = (attempt?.fails ?? 0) + 1;
				if (this.max_login_failures > 0 && fails >= this.max_login_failures) {
					this.store.setLoginAttempt(username, 0, Date.now() + this.lockout_minutes * 60_000);
					this.logger.warn(
						{ username, fails },
						`[${PLUGIN_KEY}] @{username} locked for ${this.lockout_minutes} minutes after ${fails} failures`,
					);
				} else {
					this.store.setLoginAttempt(username, fails, null);
				}
				this.logger.debug({ username }, `[${PLUGIN_KEY}] @{username} bad password`);
				this.safeAudit('auth.failure', { username, detail: { fails } });
				cb(getInternalError('error, try again'), false);
				return;
			}
			if (attempt && (attempt.fails > 0 || attempt.locked_until !== null)) {
				this.store.clearLoginAttempt(username);
			}
			this.safeAudit('auth.success', { username });
			cb(null, this.store.groupsOf(user.id));
		} catch (error) {
			this.logger.error({ error, username }, `[${PLUGIN_KEY}] authentication failed for @{username}`);
			cb(getInternalError('error, try again'), false);
		}
	}

	/**
	 * 注册用户。已存在同名用户时返回失败。
	 * 注册角色固定为普通用户 `user`（最小权限）；首个管理员请用本地管理命令创建。
	 * @param user 用户名
	 * @param password 明文口令，按 password_secret 哈希后存储
	 * @param cb 结果回调：成功回传 (null, true)，失败回传 (Error, false)
	 */
	public async adduser(user: string, password: string, cb: AuthCallback): Promise<void> {
		if (!this.allow_registration) {
			this.logger.warn({ username: user }, `[${PLUGIN_KEY}] registration is disabled, reject @{username}`);
			cb(getInternalError('registration is disabled'), false);
			return;
		}
		try {
			const exists = this.store.findByUsername(user);
			if (exists) {
				this.logger.warn({ username: user }, `[${PLUGIN_KEY}] user @{username} already exists`);
				cb(getInternalError('user already exists'), false);
				return;
			}
			this.store.createUser({
				username: user,
				password: hashPassword(password, this.password_secret),
				role: 'user',
			});
			this.logger.info({ username: user }, `[${PLUGIN_KEY}] user @{username} created`);
			this.safeAudit('user.created', { username: user });
			succeed(cb);
		} catch (error) {
			this.logger.error({ error, username: user }, `[${PLUGIN_KEY}] failed to create user @{username}`);
			cb(getInternalError('error, try again'), false);
		}
	}

	/**
	 * 修改口令：先校验旧口令，再写入新口令。
	 * @param user 用户名
	 * @param password 旧口令
	 * @param newPassword 新口令
	 * @param cb 结果回调：成功回传 (null, true)，失败回传 (Error, false)
	 */
	public async changePassword(user: string, password: string, newPassword: string, cb: AuthCallback): Promise<void> {
		try {
			const record = this.findUser(user, password);
			if (!record) {
				this.logger.warn({ username: user }, `[${PLUGIN_KEY}] change password rejected for @{username}`);
				cb(getInternalError('error, try again'), false);
				return;
			}
			this.store.updatePassword(record.id, hashPassword(newPassword, this.password_secret));
			this.safeAudit('password.changed', { username: user });
			succeed(cb);
		} catch (error) {
			this.logger.error({ error, username: user }, `[${PLUGIN_KEY}] failed to change password for @{username}`);
			cb(getInternalError('error, try again'), false);
		}
	}
}
