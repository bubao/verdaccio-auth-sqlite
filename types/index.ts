/*
 * @Description: verdaccio-auth-sqlite 自定义配置类型
 * @Author: bubao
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
	/** 口令哈希密钥；为空则不哈希（仅建议测试环境使用） */
	password_secret?: string;
	/** 是否允许远程自助注册（npm adduser）；默认 true。设为 false 即锁定注册 */
	allow_registration?: boolean;
	/** 同一账号连续认证失败达到该次数后临时锁定；默认 5，设为 0 关闭防爆破 */
	max_login_failures?: number;
	/** 触发锁定后的封禁时长（分钟）；默认 15 */
	lockout_minutes?: number;
	/** 是否记录审计事件（认证成败、注册、改密、授权拒绝等）到 audit_events 表；默认 true */
	audit_enabled?: boolean;
}

export type CustomConfig = Omit<Config, 'auth'> & {
	auth: {
		'auth-sqlite': AuthSqliteConfig;
	} & Record<string, unknown>;
};

/**
 * verdaccio 运行时传给 allow_* 的包描述带有 name/version/tag，
 * 但 @verdaccio/types 的 PackageAccess 未包含这些字段。
 */
export type AuthPluginPackage = PackageAccess & {
	name?: string;
	version?: string;
	tag?: string;
};
