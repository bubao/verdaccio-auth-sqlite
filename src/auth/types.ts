import type { AuthAccessCallback, AuthCallback, Logger, RemoteUser } from '@verdaccio/types';
import type { AuthPluginPackage } from '../../types/index';
import type { PasswordPolicy } from '../password';
import type { PackageDefaultPolicy } from '../db/types';
import type { SqliteStore } from '../db';
import type { Translator } from '../i18n';

/** 审计事件字段（与插件 safeAudit 的签名一致） */
export interface AuditFields {
	username?: string;
	packageName?: string;
	detail?: Record<string, unknown>;
}

/** 认证服务依赖（由插件实例在构造时注入） */
export interface AuthServiceOptions {
	store: SqliteStore;
	logger: Logger;
	t: Translator;
	passwordSecret: string;
	/** PBKDF2 迭代数（配置 password_iterations，默认 10000） */
	passwordIterations: number;
	allowRegistration: boolean;
	maxLoginFailures: number;
	lockoutMinutes: number;
	passwordMaxAgeDays: number;
	passwordPolicy: PasswordPolicy;
	/** 未命中任何包授权登记时的默认策略（配置 default_policy，缺省 allow） */
	defaultPolicy: PackageDefaultPolicy;
	audit: (event: string, fields: AuditFields) => void;
}

/** 对外回调协议：与 Verdaccio IPluginAuth 的各方法一一对应，实现见各模块。 */
export interface AuthService {
	authorize(user: RemoteUser, pkg: AuthPluginPackage, cb: AuthAccessCallback): void;
	authenticate(username: string, password: string, cb: AuthCallback): void;
	adduser(user: string, password: string, cb: AuthCallback): void;
	changePassword(user: string, password: string, newPassword: string, cb: AuthCallback): void;
}
