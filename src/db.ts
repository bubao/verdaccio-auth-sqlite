import Database from 'better-sqlite3';
import { SCHEMA_SQL } from './schema';

/** users 表行 */
export interface UserRow {
	id: number;
	username: string;
	password: string;
	role: string;
	email: string | null;
	created_at: string;
	updated_at: string;
}

/** packages_access 表行（授权记录） */
interface PackageAccessRow {
	user_id: number;
	group_id: number | null;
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
	email: string | null;
	created_at: string;
}

/** 新建用户的入参 */
export interface CreateUserInput {
	username: string;
	/** 已哈希的口令 */
	password: string;
	role?: string;
}

/**
 * better-sqlite3 封装的数据访问层。
 *
 * 插件运行时与本地管理命令（scripts/users.mjs）共用同一个实现：
 * 打开连接时执行幂等 DDL（空库自动建表），之后所有语句参数化执行，
 * 避免 SQL 注入。地址唯一来源是 verdaccio 配置里的 url，
 * 相对路径以进程 cwd 为基准（与运行时一致）。
 */
export class SqliteStore {
	private readonly db: Database.Database;

	/**
	 * 打开（并按需初始化）数据库。
	 * @param url SQLite 地址，允许 `file:` 前缀，例如 file:./data/verdaccio.db
	 */
	public constructor(url: string) {
		this.db = new Database(url.replace(/^file:/, ''));
		this.db.pragma('foreign_keys = ON');
		// WAL 提升并发读并降低读写互斥概率；busy_timeout 让偶发锁等待而非直接报错。
		// （:memory: 库上 journal_mode 保持 memory，该 PRAGMA 无副作用）
		this.db.pragma('journal_mode = WAL');
		this.db.pragma('busy_timeout = 5000');
		this.db.exec(SCHEMA_SQL);
	}

	/** 关闭连接（进程退出由系统回收，一般无需调用） */
	public close(): void {
		this.db.close();
	}

	/**
	 * 按用户名 + 已哈希口令查找用户。
	 * @returns 匹配的用户；不存在或口令不符返回 null
	 */
	public findByCredentials(username: string, password: string): UserRow | null {
		const row = this.db.prepare('SELECT * FROM users WHERE username = ? AND password = ? LIMIT 1').get(username, password) as
			| UserRow
			| undefined;
		return row ?? null;
	}

	/**
	 * 按用户名查找用户。
	 * @returns 匹配的用户；不存在返回 null
	 */
	public findByUsername(username: string): UserRow | null {
		const row = this.db.prepare('SELECT * FROM users WHERE username = ? LIMIT 1').get(username) as UserRow | undefined;
		return row ?? null;
	}

	/**
	 * 新建用户。
	 * @param input 用户名、已哈希口令与角色（缺省 user）
	 * @returns 新建的用户行
	 * @throws 用户名已存在时抛出 SQLITE_CONSTRAINT_UNIQUE 错误
	 */
	public createUser(input: CreateUserInput): UserRow {
		const role = input.role ?? 'user';
		return this.db
			.prepare('INSERT INTO users (username, password, role) VALUES (?, ?, ?) RETURNING *')
			.get(input.username, input.password, role) as UserRow;
	}

	/**
	 * 重置用户口令（管理员操作）。
	 * @param id 用户 ID
	 * @param password 新的已哈希口令
	 */
	public updatePassword(id: number, password: string): void {
		this.db.prepare('UPDATE users SET password = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(password, id);
	}

	/**
	 * 更新用户角色。
	 * @param id 用户 ID
	 * @param role 目标角色（admin / user）
	 */
	public updateRole(id: number, role: string): void {
		this.db.prepare('UPDATE users SET role = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(role, id);
	}

	/**
	 * 全部用户列表（按 id 升序，不含口令）。
	 * @returns 用户摘要行数组
	 */
	public listUsers(): UserListItem[] {
		return this.db
			.prepare('SELECT id, username, role, email, created_at FROM users ORDER BY id ASC')
			.all() as UserListItem[];
	}

	/**
	 * 全部用户的完整记录（**含口令哈希**，仅本地管理通道的导出功能使用）。
	 * @returns 用户行数组（按 id 升序）
	 */
	public listUserRecords(): UserRow[] {
		return this.db.prepare('SELECT * FROM users ORDER BY id ASC').all() as UserRow[];
	}

	/**
	 * 用户总数。
	 * @returns users 表行数
	 */
	public countUsers(): number {
		return (this.db.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n;
	}

	/**
	 * 管理员数量（role 为 admin 或 root）。
	 * @returns 管理员行数
	 */
	public countAdmins(): number {
		return (this.db.prepare("SELECT COUNT(*) AS n FROM users WHERE role IN ('admin', 'root')").get() as { n: number }).n;
	}

	/**
	 * 用户所属分组名（去重、过滤空值）。
	 * @param userId 用户 ID
	 * @returns 分组名数组；无分组时为空数组
	 */
	public groupsOf(userId: number): string[] {
		const rows = this.db
			.prepare(
				'SELECT DISTINCT g.name AS name FROM group_users gu JOIN groups g ON g.id = gu.group_id WHERE gu.user_id = ?',
			)
			.all(userId) as Array<{ name: string | null }>;
		return rows.map(row => row.name).filter((name): name is string => Boolean(name));
	}

	/**
	 * 读取某账号的登录失败计数与锁定状态。
	 * @param username 用户名
	 * @returns 尝试记录；无记录返回 null
	 */
	public getLoginAttempt(username: string): LoginAttemptRow | null {
		const row = this.db
			.prepare('SELECT username, fails, locked_until, updated_at FROM login_attempts WHERE username = ? LIMIT 1')
			.get(username) as LoginAttemptRow | undefined;
		return row ?? null;
	}

	/**
	 * 写入（或更新）某账号的登录失败计数 / 锁定截止时间。
	 * @param username 用户名
	 * @param fails 连续失败次数（锁定时通常为 0）
	 * @param lockedUntil 锁定截止的 Unix 毫秒时间戳；null 表示不锁定
	 */
	public setLoginAttempt(username: string, fails: number, lockedUntil: number | null): void {
		this.db
			.prepare(
				`INSERT INTO login_attempts (username, fails, locked_until) VALUES (?, ?, ?)
				 ON CONFLICT(username) DO UPDATE SET fails = excluded.fails, locked_until = excluded.locked_until, updated_at = CURRENT_TIMESTAMP`,
			)
			.run(username, fails, lockedUntil);
	}

	/**
	 * 清除某账号的失败计数与锁定（认证成功后调用）。
	 * @param username 用户名
	 */
	public clearLoginAttempt(username: string): void {
		this.db.prepare('DELETE FROM login_attempts WHERE username = ?').run(username);
	}

	/**
	 * 用户拥有的分组数量（删除用户前的保护检查）。
	 * @param userId 用户 ID
	 * @returns 拥有的 groups 行数
	 */
	public ownedGroupCount(userId: number): number {
		return (this.db.prepare('SELECT COUNT(*) AS n FROM groups WHERE owner_id = ?').get(userId) as { n: number }).n;
	}

	/**
	 * 新建分组。
	 * @param name 分组名（唯一）
	 * @param ownerId 拥有者用户 ID
	 * @throws 组名已存在时抛出 UNIQUE constraint 错误
	 */
	public createGroup(name: string, ownerId: number): GroupRow {
		return this.db.prepare('INSERT INTO groups (name, owner_id) VALUES (?, ?) RETURNING *').get(name, ownerId) as GroupRow;
	}

	/**
	 * 按名称查找分组。
	 * @returns 分组行；不存在返回 null
	 */
	public findGroupByName(name: string): GroupRow | null {
		const row = this.db.prepare('SELECT * FROM groups WHERE name = ? LIMIT 1').get(name) as GroupRow | undefined;
		return row ?? null;
	}

	/**
	 * 重命名分组。
	 * @param id 分组 ID
	 * @param name 新组名（唯一）
	 */
	public renameGroup(id: number, name: string): void {
		this.db.prepare('UPDATE groups SET name = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(name, id);
	}

	/**
	 * 全部分组列表（按 id 升序）。
	 * @returns 分组行数组
	 */
	public listGroups(): GroupRow[] {
		return this.db.prepare('SELECT * FROM groups ORDER BY id ASC').all() as GroupRow[];
	}

	/**
	 * 分组成员的用户名列表（按用户 id 升序）。
	 * @param groupId 分组 ID
	 * @returns 用户名数组
	 */
	public groupMembers(groupId: number): string[] {
		const rows = this.db
			.prepare('SELECT u.username AS username FROM group_users gu JOIN users u ON u.id = gu.user_id WHERE gu.group_id = ? ORDER BY u.id ASC')
			.all(groupId) as Array<{ username: string }>;
		return rows.map(row => row.username);
	}

	/**
	 * 添加分组成员（重复添加会触发唯一约束）。
	 * @param groupId 分组 ID
	 * @param userId 用户 ID
	 */
	public addGroupMember(groupId: number, userId: number): void {
		this.db.prepare('INSERT INTO group_users (user_id, group_id) VALUES (?, ?)').run(userId, groupId);
	}

	/**
	 * 移除分组成员。
	 * @param groupId 分组 ID
	 * @param userId 用户 ID
	 */
	public removeGroupMember(groupId: number, userId: number): void {
		this.db.prepare('DELETE FROM group_users WHERE group_id = ? AND user_id = ?').run(groupId, userId);
	}

	/**
	 * 删除分组并清理关联（事务）：分组成员、scope 及其用户授权记录；
	 * packages / packages_access 上的 group_id 由外键 ON DELETE SET NULL 自动置空。
	 * @param groupId 分组 ID
	 */
	public deleteGroupCascade(groupId: number): void {
		const cleanup = this.db.transaction((id: number) => {
			this.db.prepare('DELETE FROM group_scopes_users WHERE group_id = ?').run(id);
			this.db.prepare('DELETE FROM group_scopes WHERE group_id = ?').run(id);
			this.db.prepare('DELETE FROM group_users WHERE group_id = ?').run(id);
			// 显式删除分组授权行；否则外键 SET NULL 会把它们静默转成拥有者直授
			this.db.prepare('DELETE FROM packages_access WHERE group_id = ?').run(id);
			this.db.prepare('DELETE FROM groups WHERE id = ?').run(id);
		});
		cleanup(groupId);
	}

	/**
	 * 登记包（不存在则创建），返回 packages.id。
	 * @param name 包名
	 */
	public registerPackage(name: string): number {
		this.db
			.prepare('INSERT INTO packages (name) VALUES (?) ON CONFLICT("name", "scope") DO NOTHING')
			.run(name);
		const row = this.db.prepare('SELECT id FROM packages WHERE name = ? AND scope IS NULL LIMIT 1').get(name) as { id: number };
		return row.id;
	}

	/**
	 * 按名称查找已登记的包。
	 * @returns 包行；不存在返回 null
	 */
	public findPackageByName(name: string): { id: number } | null {
		const row = this.db.prepare('SELECT id FROM packages WHERE name = ? AND scope IS NULL LIMIT 1').get(name) as { id: number } | undefined;
		return row ?? null;
	}

	/**
	 * 授予用户对该包的访问权（重复授予幂等）。
	 * @param packageId 包 ID
	 * @param userId 用户 ID
	 */
	public grantPackageToUser(packageId: number, userId: number): void {
		this.db.prepare('INSERT OR IGNORE INTO packages_access (package_id, group_id, user_id) VALUES (?, NULL, ?)').run(packageId, userId);
	}

	/**
	 * 授予分组对该包的访问权（重复授予幂等）；登记人取分组拥有者以满足非空约束。
	 * @param packageId 包 ID
	 * @param groupId 分组 ID
	 * @throws 分组不存在时抛出 Error
	 */
	public grantPackageToGroup(packageId: number, groupId: number): void {
		const group = this.db.prepare('SELECT owner_id FROM groups WHERE id = ? LIMIT 1').get(groupId) as { owner_id: number } | undefined;
		if (!group) {
			throw new Error(`分组 id=${groupId} 不存在`);
		}
		this.db
			.prepare('INSERT OR IGNORE INTO packages_access (package_id, group_id, user_id) VALUES (?, ?, ?)')
			.run(packageId, groupId, group.owner_id);
	}

	/**
	 * 撤销用户的包授权。
	 * @param packageId 包 ID
	 * @param userId 用户 ID
	 */
	public revokePackageFromUser(packageId: number, userId: number): void {
		this.db.prepare('DELETE FROM packages_access WHERE package_id = ? AND user_id = ? AND group_id IS NULL').run(packageId, userId);
	}

	/**
	 * 撤销分组的包授权。
	 * @param packageId 包 ID
	 * @param groupId 分组 ID
	 */
	public revokePackageFromGroup(packageId: number, groupId: number): void {
		this.db.prepare('DELETE FROM packages_access WHERE package_id = ? AND group_id = ?').run(packageId, groupId);
	}

	/**
	 * 包授权明细（管理命令展示用）。
	 * @param packageName 可选：只看某个包
	 * @returns 授权行数组（分组授权行的 username 为登记人=组拥有者）
	 */
	public listPackageGrants(packageName?: string): PackageGrantRow[] {
		const sql =
			'SELECT p.name AS package, u.username AS username, g.name AS "group" FROM packages_access pa ' +
			'JOIN packages p ON p.id = pa.package_id ' +
			'LEFT JOIN users u ON u.id = pa.user_id ' +
			'LEFT JOIN groups g ON g.id = pa.group_id' +
			(packageName !== undefined ? ' WHERE p.name = ?' : '') +
			' ORDER BY p.name ASC, u.username ASC, g.name ASC';
		return (packageName !== undefined
			? this.db.prepare(sql).all(packageName)
			: this.db.prepare(sql).all()) as PackageGrantRow[];
	}

	/**
	 * 包级授权：未登记到 packages 表、或该包没有任何授权记录时放行；
	 * 否则要求命中用户直授记录或用户所在分组的记录。
	 * @param user 已认证用户行
	 * @param packageName 包名
	 * @returns 是否允许访问
	 */
	public isPackageGranted(user: UserRow, packageName: string): boolean {
		const pkg = this.db.prepare('SELECT id FROM packages WHERE name = ? LIMIT 1').get(packageName) as { id: number } | undefined;
		if (!pkg) {
			return true;
		}
		const grants = this.db.prepare('SELECT user_id, group_id FROM packages_access WHERE package_id = ?').all(pkg.id) as PackageAccessRow[];
		if (grants.length === 0) {
			return true;
		}
		if (grants.some(grant => grant.user_id === user.id && grant.group_id === null)) {
			return true;
		}
		const groupIds = Array.from(new Set(grants.map(grant => grant.group_id).filter((groupId): groupId is number => groupId !== null)));
		if (groupIds.length === 0) {
			return false;
		}
		const placeholders = groupIds.map(() => '?').join(', ');
		const hit = this.db
			.prepare(`SELECT 1 FROM group_users WHERE user_id = ? AND group_id IN (${placeholders}) LIMIT 1`)
			.get(user.id, ...groupIds);
		return Boolean(hit);
	}

	/**
	 * 记录一条审计事件。写库失败不抛错（由调用方包裹），避免影响主流程。
	 * @param event 事件名（如 auth.success / access.denied）
	 * @param fields 用户名、包名与附加详情（序列化为 JSON 存入 detail）
	 */
	public recordAuditEvent(
		event: string,
		fields: { username?: string; packageName?: string; detail?: Record<string, unknown> } = {},
	): void {
		this.db
			.prepare('INSERT INTO audit_events (event, username, package, detail) VALUES (?, ?, ?, ?)')
			.run(event, fields.username ?? null, fields.packageName ?? null, fields.detail === undefined ? null : JSON.stringify(fields.detail));
	}

	/**
	 * 最近的审计事件（按时间倒序，默认 50 条）。
	 * @param limit 返回条数上限
	 */
	public listAuditEvents(limit = 50): AuditEventRow[] {
		return this.db.prepare('SELECT * FROM audit_events ORDER BY id DESC LIMIT ?').all(limit) as AuditEventRow[];
	}

	/**
	 * 删除用户并清理其关联数据（事务）：
	 * packages_access / group_users / group_scopes_users 中该用户的记录、
	 * packages 上其 owner_id 置空，最后删除用户本身。
	 * @param userId 用户 ID
	 */
	public deleteUserCascade(userId: number): void {
		const cleanup = this.db.transaction((id: number) => {
			this.db.prepare('DELETE FROM packages_access WHERE user_id = ?').run(id);
			this.db.prepare('DELETE FROM group_users WHERE user_id = ?').run(id);
			this.db.prepare('DELETE FROM group_scopes_users WHERE user_id = ?').run(id);
			this.db.prepare('UPDATE packages SET owner_id = NULL WHERE owner_id = ?').run(id);
			this.db.prepare('DELETE FROM users WHERE id = ?').run(id);
		});
		cleanup(userId);
	}
}
