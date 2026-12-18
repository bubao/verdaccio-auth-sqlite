/*
 * @Description: verdaccio-auth-sqlite 自定义配置类型
 */
import { Config, PackageAccess } from '@verdaccio/types';

/**
 * auth-sqlite 插件在 verdaccio.yaml 中的配置：
 *
 *   auth:
 *     auth-sqlite:
 *       url: file:./data/verdaccio.db
 *       password_secret: your-secret
 */
export interface AuthSqliteConfig {
	/** SQLite 数据库地址，例如 file:./data/verdaccio.db（file: 前缀可省略）；相对路径以 Verdaccio 进程 cwd 为基准 */
	url: string;
	/** 口令哈希密钥；作为 PBKDF2 pepper 参与 KDF（为空则仅靠每账号随机盐） */
	password_secret?: string;
	/** PBKDF2 迭代数；默认 10000，必须是正整数 */
	password_iterations?: number;
	/** 是否在 Verdaccio 上挂载管理 REST API；默认读取 middlewares.auth-sqlite.enabled（缺省 true） */
	middleware_enabled?: boolean;
	/** 是否允许远程自助注册（npm adduser）；默认 true。设为 false 即锁定注册 */
	allow_registration?: boolean;
	/** 同一账号连续认证失败达到该次数后临时锁定；默认 5，设为 0 关闭防爆破 */
	max_login_failures?: number;
	/** 触发锁定后的封禁时长（分钟）；默认 15 */
	lockout_minutes?: number;
	/** 是否记录审计事件（认证成败、注册、改密、授权拒绝等）到 audit_events 表；默认 true */
	audit_enabled?: boolean;
	/** 密码强度策略；未配置的项不校验（向后兼容） */
	password_policy?: {
		/** 最小长度 */
		min_length?: number;
		/** 需同时包含大写和小写字母 */
		require_mixed_case?: boolean;
		/** 需包含至少一位数字 */
		require_number?: boolean;
	};
	/** 口令最大有效期（天）；默认 0 表示永不过期。过期后登录被拒，需先改密 */
	password_max_age_days?: number;
	/**
	 * 未命中任何包授权登记（精确名或 `@scope/*` 通配）时的默认策略：
	 * `allow`（缺省，未登记包对所有已认证用户开放）或 `deny`（白名单模式，
	 * 未登记包对已认证用户一律拒绝）。匿名访问无论该配置一律拒绝。
	 */
	default_policy?: 'allow' | 'deny';
	/**
	 * 界面语言，可选 `zh-CN` / `en-US`（解析宽容：大小写、`zh`、`zh_CN`、`zh-Hans` 等均可）。
	 * 插件日志与回传文案按此输出；本地 CLI 可用 `--locale` / `AUTH_SQLITE_LOCALE` 临时覆盖。
	 * 缺省 `zh-CN`。
	 */
	locale?: string;
	/**
	 * 自定义语言目录：启动时读取其中 `<tag>.json|.yaml|.yml|.js|.cjs` 并叠加到内置目录
	 * （未提及的键回落内置中文）。缺省使用约定目录 `locales/`（相对 Verdaccio 进程 cwd，
	 * 存在才加载）；显式配置指向的目录不存在则构造抛错。可用于新增语言或改写文案。
	 */
	locale_dir?: string;
	/**
	 * 内联自定义文案：点分键或嵌套对象（`{ ui: { nav: { users: '用户' } } }`），
	 * 叠加在内置目录与 `locale_dir` 之上，优先级最高；未提及的键保持原样。
	 * 值必须是字符串或嵌套对象，非法时构造抛错。
	 */
	messages?: Record<string, unknown>;
	/**
	 * 启动时校验文案键名：`warn` 记录未知键日志（拼错的键不会生效）；
	 * `error` 直接构造失败；缺省 `off` 不校验。
	 */
	locale_check?: 'off' | 'warn' | 'error';
}

export type CustomConfig = Omit<Config, 'auth'> & {
	auth: {
		'auth-sqlite': AuthSqliteConfig;
	} & Record<string, unknown>;
};

/**
 * middlewares 段中本插件的配置。Verdaccio 7 不再把全量配置合并进插件第一参数，
 * middleware 实例拿到的第一参数只有这个子段。
 */
export interface MiddlewareSqliteConfig {
	/** 是否挂载 /admin-sqlite 管理 REST API；缺省 true */
	enabled?: boolean;
}

/**
 * 插件构造函数的第一参数：Verdaccio 6 经 legacyMergeConfigs 传入全量配置；
 * Verdaccio 7 只传插件自身子段（auth 段或 middlewares 段）。第二参数
 * `options.config` 在两个版本中都携带全量配置，解析时优先使用它。
 */
export type PluginInitConfig = CustomConfig | AuthSqliteConfig | MiddlewareSqliteConfig;

/**
 * verdaccio 运行时传给 allow_* 的包描述带有 name/version/tag，
 * 但 @verdaccio/types 的 PackageAccess 未包含这些字段。
 */
export type AuthPluginPackage = PackageAccess & {
	name?: string;
	version?: string;
	tag?: string;
};
