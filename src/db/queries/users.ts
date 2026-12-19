import type Database from 'better-sqlite3';
import type { CreateUserInput, UserListItem, UserRow } from '../types';
import { verifyPassword } from '../../password';
import { isAdminRole } from '../../roles';

/** 用户域查询：账号读写、角色统计、所属分组与级联删除。 */
export interface UserQueries {
	findByCredentials(username: string, password: string, secret: string): UserRow | null;
	findByUsername(username: string): UserRow | null;
	createUser(input: CreateUserInput): UserRow;
	updatePassword(id: number, password: string): void;
	updateRole(id: number, role: string): void;
	listUsers(): UserListItem[];
	listUserRecords(): UserRow[];
	countUsers(): number;
	countAdmins(): number;
	/** 启用状态的管理员数量（role 为 admin/root 且未禁用），禁用保护用 */
	countEnabledAdmins(): number;
	/**
	 * 该账号是否为「唯一处于启用状态的管理员」。
	 *
	 * 降级 / 删除 / 禁用三处保护共用同一判定，避免 REST 与 CLI 各自实现导致口径漂移
	 * （历史上降级/删除漏判 root、且按含禁用的 countAdmins 计数）。
	 */
	isLastEnabledAdmin(record: UserRow): boolean;
	setDisabled(id: number, value: string | null): void;
	groupsOf(userId: number): string[];
	deleteUserCascade(userId: number): void;
}

export function createUserQueries(db: Database.Database): UserQueries {
	return {
		/**
		 * 按用户名 + 明文口令查找用户（哈希校验在库外常量时间完成，避免把摘要算法带进 SQL）。
		 * @param username 登录用户名
		 * @param password 明文口令
		 * @param secret PBKDF2 pepper（配置 password_secret）
		 * @returns 匹配的用户；不存在或口令不符返回 null
		 */
		findByCredentials(username, password, secret) {
			const row = db.prepare('SELECT * FROM users WHERE username = ? LIMIT 1').get(username) as
				UserRow | undefined;
			if (!row || !verifyPassword(row.password, password, secret)) {
				return null;
			}
			return row;
		},

		/**
		 * 按用户名查找用户。
		 * @returns 匹配的用户；不存在返回 null
		 */
		findByUsername(username) {
			const row = db.prepare('SELECT * FROM users WHERE username = ? LIMIT 1').get(username) as
				UserRow | undefined;
			return row ?? null;
		},

		/**
		 * 新建用户。
		 * @param input 用户名、已哈希口令与角色（缺省 user）
		 * @throws 用户名已存在时抛出 SQLITE_CONSTRAINT_UNIQUE 错误
		 */
		createUser(input) {
			const role = input.role ?? 'user';
			// 显式写入 password_changed_at：旧库经迁移补列后默认值是 1970（见 connection.ts），
			// 依赖 schema 默认 CURRENT_TIMESTAMP 会让迁移库上的新账号一出生就「口令过期」
			return db
				.prepare(
					'INSERT INTO users (username, password, role, password_changed_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP) RETURNING *',
				)
				.get(input.username, input.password, role) as UserRow;
		},

		/**
		 * 重置用户口令（管理员操作）。
		 * @param id 用户 ID
		 * @param password 新的已哈希口令
		 */
		updatePassword(id, password) {
			db.prepare(
				'UPDATE users SET password = ?, password_changed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
			).run(password, id);
		},

		/**
		 * 更新用户角色。
		 * @param id 用户 ID
		 * @param role 目标角色（admin / user）
		 */
		updateRole(id, role) {
			db.prepare('UPDATE users SET role = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(role, id);
		},

		/**
		 * 全部用户列表（按 id 升序，不含口令）。
		 */
		listUsers() {
			return db
				.prepare('SELECT id, username, role, disabled_at, created_at FROM users ORDER BY id ASC')
				.all() as UserListItem[];
		},

		/**
		 * 全部用户的完整记录（**含口令哈希**，仅本地管理通道的导出功能使用）。
		 */
		listUserRecords() {
			return db.prepare('SELECT * FROM users ORDER BY id ASC').all() as UserRow[];
		},

		/** 用户总数。 */
		countUsers() {
			return (db.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n;
		},

		/** 管理员数量（role 为 admin 或 root）。 */
		countAdmins() {
			return (
				db.prepare("SELECT COUNT(*) AS n FROM users WHERE role IN ('admin', 'root')").get() as { n: number }
			).n;
		},

		/** 启用状态的管理员数量：禁用最后一名可用管理员会被保护规则拒绝。 */
		countEnabledAdmins() {
			return (
				db
					.prepare("SELECT COUNT(*) AS n FROM users WHERE role IN ('admin', 'root') AND disabled_at IS NULL")
					.get() as { n: number }
			).n;
		},

		/**
		 * 是否为「唯一处于启用状态的管理员」：角色含 root，且自身必须在启用中
		 * （已禁用的管理员被降级/删除不应再触发保护）。
		 */
		isLastEnabledAdmin(record) {
			if (!isAdminRole(record.role) || record.disabled_at != null) {
				return false;
			}
			return (
				(
					db
						.prepare(
							"SELECT COUNT(*) AS n FROM users WHERE role IN ('admin', 'root') AND disabled_at IS NULL",
						)
						.get() as { n: number }
				).n <= 1
			);
		},

		/**
		 * 设置 / 清除账号禁用标记。
		 * @param id 用户 ID
		 * @param value 禁用时间戳（ISO）；null 表示恢复启用
		 */
		setDisabled(id, value) {
			db.prepare('UPDATE users SET disabled_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(value, id);
		},

		/**
		 * 用户所属分组名（去重、过滤空值）。
		 * @returns 分组名数组；无分组时为空数组
		 */
		groupsOf(userId) {
			const rows = db
				.prepare(
					'SELECT DISTINCT g.name AS name FROM group_users gu JOIN groups g ON g.id = gu.group_id WHERE gu.user_id = ?',
				)
				.all(userId) as Array<{ name: string | null }>;
			return rows.map((row) => row.name).filter((name): name is string => Boolean(name));
		},

		/**
		 * 删除用户并清理其关联数据（事务）：
		 * login_attempts / packages_access / group_users 中该用户的记录，
		 * 最后删除用户本身。包归属不再挂在 users 上，无需（也不允许）置空列。
		 */
		deleteUserCascade(userId) {
			const cleanup = db.transaction((id: number) => {
				// 失败计数与锁定窗口按用户名存留，不随账号删除会由同名新账号继承
				db.prepare('DELETE FROM login_attempts WHERE username = (SELECT username FROM users WHERE id = ?)').run(
					id,
				);
				// 该用户创建的邀请码一并回收（created_by 外键为 RESTRICT，不清理会阻止删除）
				db.prepare('DELETE FROM invites WHERE created_by = ?').run(id);
				db.prepare('DELETE FROM packages_access WHERE user_id = ?').run(id);
				db.prepare('DELETE FROM group_users WHERE user_id = ?').run(id);
				db.prepare('DELETE FROM users WHERE id = ?').run(id);
			});
			cleanup(userId);
		},
	};
}
