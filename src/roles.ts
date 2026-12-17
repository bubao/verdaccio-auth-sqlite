/**
 * 用户角色常量与判定。
 *
 * 插件与本地管理命令（scripts/users.mjs）共用同一份定义，
 * 保证「谁能管理账号」在两条链路上语义一致。
 */

/** 视为管理员的角色；`root` 是历史 schema 的默认值，作为管理员别名保留兼容 */
export const ADMIN_ROLES: readonly string[] = ['admin', 'root'];

/** 可授予的角色枚举 */
export const ROLES: readonly string[] = ['admin', 'user'];

/** 断言角色合法，非法时抛错 */
export function assertRole(role: string): void {
	if (!ROLES.includes(role)) {
		throw new Error(`非法角色 "${role}"（应为 ${ROLES.join(' / ')}）`);
	}
}

/** 判断某个角色是否为管理员 */
export function isAdminRole(role: string | null | undefined): boolean {
	return typeof role === 'string' && ADMIN_ROLES.includes(role);
}
