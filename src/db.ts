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
	 * 用户拥有的分组数量（删除用户前的保护检查）。
	 * @param userId 用户 ID
	 * @returns 拥有的 groups 行数
	 */
	public ownedGroupCount(userId: number): number {
		return (this.db.prepare('SELECT COUNT(*) AS n FROM groups WHERE owner_id = ?').get(userId) as { n: number }).n;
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
