/** SqliteStore 各表行与入参的类型定义（按表集中，便于查询模块复用）。 */

/** users 表行 */
export interface UserRow {
	id: number;
	username: string;
	password: string;
	role: string;
	/** 禁用时间戳（ISO）；null 表示账号处于启用状态 */
	disabled_at: string | null;
	password_changed_at: string;
	created_at: string;
	updated_at: string;
}

/** 锁定中的账号（security:status 用） */
export interface LockedAccountRow {
	username: string;
	fails: number;
	/** Unix 毫秒；null 表示未锁定但有失败计数 */
	locked_until: number | null;
}

/** invites 表行（邀请码） */
export interface InviteRow {
	code: string;
	note: string | null;
	used_at: string | null;
	used_by: number | null;
	expires_at: string | null;
	created_by: number;
	created_at: string;
}

/** groups 表行（分组） */
export interface GroupRow {
	id: number;
	name: string;
	owner_id: number;
	disabled: boolean | number;
	created_at: string;
	updated_at: string;
}

/** 未命中任何包授权登记时的默认策略：放行（缺省，向后兼容）或拒绝（白名单模式） */
export type PackageDefaultPolicy = 'allow' | 'deny';

/** 包授权明细行（管理命令展示用） */
export interface PackageGrantRow {
	package: string;
	username: string | null;
	group: string | null;
}

/** audit_events 表行 */
export interface AuditEventRow {
	id: number;
	event: string;
	username: string | null;
	package: string | null;
	detail: string | null;
	created_at: string;
}

/** login_attempts 表行（登录失败计数 / 锁定窗口） */
export interface LoginAttemptRow {
	username: string;
	fails: number;
	/** 锁定截止时间（Unix 毫秒）；null 表示未锁定 */
	locked_until: number | null;
	updated_at: string;
}

/** 用户列表项（管理命令用，不含口令） */
export interface UserListItem {
	id: number;
	username: string;
	role: string;
	/** 禁用时间戳（ISO）；null 表示启用 */
	disabled_at: string | null;
	created_at: string;
}

/** 新建用户的入参 */
export interface CreateUserInput {
	username: string;
	/** 已哈希的口令 */
	password: string;
	role?: string;
}
