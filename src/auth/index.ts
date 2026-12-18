import type { AuthService, AuthServiceOptions } from './types';
import { createAuthorize } from './authorize';
import { createAuthenticate } from './authenticate';
import { createAdduser, createChangePassword } from './accounts';

export type { AuditFields, AuthService, AuthServiceOptions } from './types';

/**
 * 组装认证服务：把数据层、日志、翻译、策略配置与审计回调注入各回调实现，
 * 插件实例只持有本服务对象，对外仍暴露 Verdaccio 回调方法。
 */
export function createAuthService(options: AuthServiceOptions): AuthService {
	return {
		authorize: createAuthorize(options),
		authenticate: createAuthenticate(options),
		adduser: createAdduser(options),
		changePassword: createChangePassword(options),
	};
}
