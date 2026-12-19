import Database from 'better-sqlite3';
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { SqliteStore } from '../db';
import { PARTIAL_INDEX_SQL, SCHEMA_SQL } from '../schema';

/**
 * SqliteStore 集成测试：在系统临时目录中打开真实 SQLite 文件，
 * 覆盖自动建表、认证查询、角色统计、分组授权与级联删除等 SQL 逻辑。
 */
describe('SqliteStore', () => {
	let dir: string;
	let dbPath: string;
	let store: SqliteStore;
	let raw: Database.Database;

	beforeEach(() => {
		dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-'));
		dbPath = join(dir, 'test.db');
		store = new SqliteStore(`file:${dbPath}`);
		raw = new Database(dbPath);
	});

	afterEach(() => {
		raw.close();
		store.close();
		rmSync(dir, { recursive: true, force: true });
	});

	test('空库打开时自动建表且允许省略 file: 前缀', () => {
		expect(store.countUsers()).toBe(0);
		expect(store.listUsers()).toEqual([]);
		const alias = new SqliteStore(dbPath);
		expect(alias.countUsers()).toBe(0);
		alias.close();
	});

	test('连接启用 WAL 与 busy_timeout', () => {
		expect((raw.pragma('journal_mode', { simple: true }) as unknown as string).toLowerCase()).toBe('wal');
		expect(raw.pragma('busy_timeout', { simple: true })).toBe(5000);
	});

	test.each([
		['纯相对路径', 'plain.db'],
		['file: 相对路径', 'file:rel.db'],
		['file::memory: 内存库', 'file::memory:'],
	])('url 形式 %s 均可正常打开并自动建表', (_label, url) => {
		const previous = process.cwd();
		process.chdir(dir); // 相对路径以 cwd 为基准，限制在临时目录内
		const alias = new SqliteStore(url);
		try {
			expect(alias.countUsers()).toBe(0);
		} finally {
			alias.close();
			process.chdir(previous);
		}
	});

	test('file: 绝对路径可正常打开并自动建表', () => {
		const alias = new SqliteStore(`file:${join(dir, 'abs.db')}`);
		try {
			expect(alias.countUsers()).toBe(0);
		} finally {
			alias.close();
		}
	});

	test('创建用户后可按凭据与用户名查询', () => {
		store.createUser({ username: 'alice', password: 'hash-a', role: 'admin' });
		expect(store.findByUsername('alice')?.role).toBe('admin');
		expect(store.findByCredentials('alice', 'hash-a', '')?.id).toBe(1);
		expect(store.findByCredentials('alice', 'wrong', '')).toBeNull();
		expect(store.findByUsername('bob')).toBeNull();
		expect(store.countUsers()).toBe(1);
	});

	test('重复用户名触发唯一约束', () => {
		store.createUser({ username: 'alice', password: 'h' });
		expect(() => store.createUser({ username: 'alice', password: 'h2' })).toThrow(/UNIQUE constraint failed/);
	});

	test('角色更新与管理员统计（含历史 root 别名）', () => {
		store.createUser({ username: 'a', password: 'h', role: 'admin' });
		store.createUser({ username: 'b', password: 'h', role: 'root' });
		store.createUser({ username: 'c', password: 'h', role: 'user' });
		expect(store.countAdmins()).toBe(2);
		store.updateRole(3, 'admin');
		expect(store.countAdmins()).toBe(3);
		store.updatePassword(1, 'new-hash');
		expect(store.findByCredentials('a', 'new-hash', '')).not.toBeNull();
	});

	test('groupsOf 返回去重后的分组名', () => {
		const alice = store.createUser({ username: 'alice', password: 'h' });
		raw.prepare('INSERT INTO groups (name, owner_id) VALUES (?, ?)').run('team-a', alice.id);
		raw.prepare('INSERT INTO groups (name, owner_id) VALUES (?, ?)').run('team-b', alice.id);
		const groupA = raw.prepare("SELECT id FROM groups WHERE name = 'team-a'").get() as { id: number };
		const groupB = raw.prepare("SELECT id FROM groups WHERE name = 'team-b'").get() as { id: number };
		raw.prepare('INSERT INTO group_users (user_id, group_id) VALUES (?, ?)').run(alice.id, groupA.id);
		raw.prepare('INSERT INTO group_users (user_id, group_id) VALUES (?, ?)').run(alice.id, groupB.id);
		expect(store.groupsOf(alice.id).sort()).toEqual(['team-a', 'team-b']);
		expect(store.groupsOf(999)).toEqual([]);
	});

	test('isPackageGranted：未登记或无授权记录的包放行', () => {
		const alice = store.createUser({ username: 'alice', password: 'h' });
		expect(store.isPackageGranted(alice, 'unknown-pkg')).toBe(true);
		raw.prepare("INSERT INTO packages (name, scope) VALUES ('pkg', NULL)").run();
		expect(store.isPackageGranted(alice, 'pkg')).toBe(true);
	});

	test('isPackageGranted：用户直授命中', () => {
		const alice = store.createUser({ username: 'alice', password: 'h' });
		raw.prepare("INSERT INTO packages (name) VALUES ('pkg')").run();
		const pkg = raw.prepare("SELECT id FROM packages WHERE name = 'pkg'").get() as { id: number };
		raw.prepare('INSERT INTO packages_access (package_id, user_id) VALUES (?, ?)').run(pkg.id, alice.id);
		expect(store.isPackageGranted(alice, 'pkg')).toBe(true);
		const bob = store.createUser({ username: 'bob', password: 'h' });
		expect(store.isPackageGranted(bob, 'pkg')).toBe(false);
	});

	test('isPackageGranted：所属分组命中', () => {
		const alice = store.createUser({ username: 'alice', password: 'h' });
		const owner = store.createUser({ username: 'owner', password: 'h', role: 'admin' });
		raw.prepare('INSERT INTO groups (name, owner_id) VALUES (?, ?)').run('team-x', owner.id);
		const group = raw.prepare("SELECT id FROM groups WHERE name = 'team-x'").get() as { id: number };
		raw.prepare('INSERT INTO group_users (user_id, group_id) VALUES (?, ?)').run(alice.id, group.id);
		raw.prepare("INSERT INTO packages (name) VALUES ('pkg')").run();
		const pkg = raw.prepare("SELECT id FROM packages WHERE name = 'pkg'").get() as { id: number };
		raw.prepare('INSERT INTO packages_access (package_id, group_id, user_id) VALUES (?, ?, ?)').run(
			pkg.id,
			group.id,
			owner.id,
		);
		expect(store.isPackageGranted(alice, 'pkg')).toBe(true);
		const bob = store.createUser({ username: 'bob', password: 'h' });
		expect(store.isPackageGranted(bob, 'pkg')).toBe(false);
	});

	test('isPackageGranted：@scope/* 通配授权覆盖整个 scope', () => {
		const alice = store.createUser({ username: 'alice', password: 'h' });
		const bob = store.createUser({ username: 'bob', password: 'h' });
		const pkgId = store.registerPackage('@org/*');
		store.grantPackageToUser(pkgId, alice.id);
		expect(store.isPackageGranted(alice, '@org/a')).toBe(true);
		expect(store.isPackageGranted(alice, '@org/b')).toBe(true);
		expect(store.isPackageGranted(bob, '@org/a')).toBe(false);
		// 不匹配的 scope 不受该登记约束（回落默认放行）；前缀为 '@org/'，不含 '@org' 本身
		expect(store.isPackageGranted(bob, '@other/a')).toBe(true);
		expect(store.isPackageGranted(bob, '@org')).toBe(true);
	});

	test('isPackageGranted：精确登记与通配登记并集，任一命中即放行', () => {
		const alice = store.createUser({ username: 'alice', password: 'h' });
		const bob = store.createUser({ username: 'bob', password: 'h' });
		const wildcard = store.registerPackage('@org/*');
		const exact = store.registerPackage('@org/open');
		store.grantPackageToUser(wildcard, alice.id);
		store.grantPackageToUser(exact, bob.id);
		expect(store.isPackageGranted(alice, '@org/secret')).toBe(true);
		expect(store.isPackageGranted(bob, '@org/open')).toBe(true);
		expect(store.isPackageGranted(bob, '@org/secret')).toBe(false);
	});

	test('default_policy=deny：未登记或登记无授权的包一律拒绝', () => {
		const alice = store.createUser({ username: 'alice', password: 'h' });
		const pkgId = store.registerPackage('open-pkg');
		expect(store.isPackageGranted(alice, 'unknown-pkg', 'deny')).toBe(false);
		// 登记了但没有授权记录同样视为无约束，按 deny 处理
		expect(store.isPackageGranted(alice, 'open-pkg', 'deny')).toBe(false);
		store.grantPackageToUser(pkgId, alice.id);
		expect(store.isPackageGranted(alice, 'open-pkg', 'deny')).toBe(true);
	});

	test('分组：创建 / 查询 / 重命名 / 成员维护', () => {
		const alice = store.createUser({ username: 'alice', password: 'h', role: 'admin' });
		const bob = store.createUser({ username: 'bob', password: 'h' });
		store.createGroup('team-a', alice.id);
		expect(store.listGroups().map((group) => group.name)).toEqual(['team-a']);
		const group = store.findGroupByName('team-a');
		expect(group?.owner_id).toBe(alice.id);
		expect(() => store.createGroup('team-a', bob.id)).toThrow(/UNIQUE constraint failed/);

		store.addGroupMember(group!.id, bob.id);
		expect(store.groupMembers(group!.id)).toEqual(['bob']);
		expect(() => store.addGroupMember(group!.id, bob.id)).toThrow(/UNIQUE constraint failed/);

		store.renameGroup(group!.id, 'team-b');
		expect(store.findGroupByName('team-b')).not.toBeNull();
		expect(store.findGroupByName('team-a')).toBeNull();

		store.removeGroupMember(group!.id, bob.id);
		expect(store.groupMembers(group!.id)).toEqual([]);
	});

	test('包授权：用户直授与分组授予、撤销及幂等，isPackageGranted 联动', () => {
		const alice = store.createUser({ username: 'alice', password: 'h', role: 'admin' });
		const bob = store.createUser({ username: 'bob', password: 'h' });
		const carol = store.createUser({ username: 'carol', password: 'h' });
		const group = store.createGroup('team-x', alice.id);
		store.addGroupMember(group.id, bob.id);

		const pkgId = store.registerPackage('pkg');
		expect(store.findPackageByName('pkg')?.id).toBe(pkgId);

		// 未登记授权记录时放行（语义：无记录 = 开放）
		expect(store.isPackageGranted(carol, 'pkg')).toBe(true);

		store.grantPackageToGroup(pkgId, group.id);
		expect(store.isPackageGranted(bob, 'pkg')).toBe(true);
		// 幂等：重复授予不新增行
		store.grantPackageToGroup(pkgId, group.id);
		expect(store.listPackageGrants('pkg')).toHaveLength(1);

		store.grantPackageToUser(pkgId, carol.id);
		expect(store.isPackageGranted(carol, 'pkg')).toBe(true);
		expect(store.listPackageGrants('pkg')).toEqual([
			{ package: 'pkg', username: 'alice', group: 'team-x' },
			{ package: 'pkg', username: 'carol', group: null },
		]);

		store.revokePackageFromGroup(pkgId, group.id);
		expect(store.isPackageGranted(bob, 'pkg')).toBe(false);
		expect(store.isPackageGranted(carol, 'pkg')).toBe(true);
		store.revokePackageFromUser(pkgId, carol.id);
		expect(store.listPackageGrants('pkg')).toEqual([]);
		expect(() => store.grantPackageToGroup(pkgId, 999)).toThrow(/不存在/);
	});

	test('包登记幂等：同名重复登记只保留一行且返回同一 id', () => {
		const first = store.registerPackage('@s/pkg');
		const second = store.registerPackage('@s/pkg');
		expect(second).toBe(first);
		expect(raw.prepare("SELECT COUNT(*) AS n FROM packages WHERE name = '@s/pkg'").get()).toEqual({ n: 1 });
		expect(store.findPackageByName('@s/pkg')?.id).toBe(first);
	});

	test('分组授权与拥有者直授共存（user_id 占位不被唯一索引误伤）', () => {
		const alice = store.createUser({ username: 'alice', password: 'h', role: 'admin' });
		const bob = store.createUser({ username: 'bob', password: 'h' });
		const group = store.createGroup('team-x', alice.id);
		store.addGroupMember(group.id, bob.id);

		// 先直授拥有者，再授予其拥有的分组：旧版全量唯一索引会静默丢弃后者
		const pkgId = store.registerPackage('pkg');
		store.grantPackageToUser(pkgId, alice.id);
		store.grantPackageToGroup(pkgId, group.id);
		expect(store.listPackageGrants('pkg')).toHaveLength(2);
		expect(store.isPackageGranted(alice, 'pkg')).toBe(true);
		expect(store.isPackageGranted(bob, 'pkg')).toBe(true);

		// 反向顺序同样成立
		const otherPkg = store.registerPackage('pkg2');
		store.grantPackageToGroup(otherPkg, group.id);
		store.grantPackageToUser(otherPkg, alice.id);
		expect(store.listPackageGrants('pkg2')).toHaveLength(2);
		expect(store.isPackageGranted(bob, 'pkg2')).toBe(true);
	});

	test('删除分组级联清理成员与分组授权（不转为拥有者直授）', () => {
		const alice = store.createUser({ username: 'alice', password: 'h', role: 'admin' });
		const bob = store.createUser({ username: 'bob', password: 'h' });
		const group = store.createGroup('team-x', alice.id);
		store.addGroupMember(group.id, bob.id);
		const pkgId = store.registerPackage('pkg');
		store.grantPackageToGroup(pkgId, group.id);

		store.deleteGroupCascade(group.id);
		expect(store.findGroupByName('team-x')).toBeNull();
		expect(store.groupMembers(group.id)).toEqual([]);
		// 分组授权行被删除而非置空转成 alice 直授
		expect(store.listPackageGrants('pkg')).toEqual([]);
		expect(
			raw
				.prepare('SELECT COUNT(*) AS n FROM packages_access WHERE user_id = ? AND group_id IS NULL')
				.get(alice.id),
		).toMatchObject({ n: 0 });
	});

	test('listUsers 按 id 升序返回摘要且不含口令', () => {
		store.createUser({ username: 'alice', password: 'hash-a', role: 'admin' });
		store.createUser({ username: 'bob', password: 'hash-b', role: 'user' });
		const rows = store.listUsers();
		expect(rows.map((row) => row.username)).toEqual(['alice', 'bob']);
		expect(rows[0]).toMatchObject({ id: 1, role: 'admin' });
		expect(rows[0]).not.toHaveProperty('password');
	});

	test('scripts/init.sql 与 src/schema.ts 的 DDL 语句集合一致（防双写漂移）', () => {
		const initSql = readFileSync(resolve(__dirname, '..', '..', 'scripts', 'init.sql'), 'utf8');
		const normalize = (sql: string) =>
			sql
				.split(';')
				.map((part) => part.replace(/--[^\n]*/g, ' '))
				.map((part) => part.replace(/\s+/g, ' ').trim())
				.filter(Boolean)
				.sort();
		expect(normalize(initSql)).toEqual(normalize(`${SCHEMA_SQL}\n${PARTIAL_INDEX_SQL}`));
	});

	test('listUserRecords 返回含口令哈希的完整记录（仅管理导出用）', () => {
		store.createUser({ username: 'alice', password: 'hash-a', role: 'admin' });
		const rows = store.listUserRecords();
		expect(rows).toHaveLength(1);
		expect(rows[0]).toMatchObject({ username: 'alice', password: 'hash-a', role: 'admin' });
	});

	test('findPackageByName / listPackageGrants 的空结果分支', () => {
		expect(store.findPackageByName('nope')).toBeNull();
		expect(store.listPackageGrants()).toEqual([]);
	});

	test('audit_events：记录、倒序查询与 limit', () => {
		expect(store.listAuditEvents()).toEqual([]);
		// 不带任何可选字段（覆盖默认空值序列化）
		store.recordAuditEvent('custom.event');
		expect(store.listAuditEvents(1)[0]).toMatchObject({
			event: 'custom.event',
			username: null,
			package: null,
			detail: null,
		});
		store.recordAuditEvent('auth.success', { username: 'alice' });
		store.recordAuditEvent('access.denied', {
			username: 'alice',
			packageName: 'pkg',
			detail: { reason: 'no grant' },
		});
		const rows = store.listAuditEvents();
		expect(rows).toHaveLength(3);
		expect(rows[0]).toMatchObject({ event: 'access.denied', username: 'alice', package: 'pkg' });
		expect(JSON.parse(rows[0].detail!)).toEqual({ reason: 'no grant' });
		expect(rows[1].event).toBe('auth.success');
		expect(rows[2].event).toBe('custom.event');
		store.recordAuditEvent('auth.failure', { username: 'bob', detail: { fails: 3 } });
		expect(store.listAuditEvents(1)).toHaveLength(1);
		expect(store.listAuditEvents(2).map((row) => row.event)).toEqual(['auth.failure', 'access.denied']);
	});

	test('login_attempts：失败计数写入、更新与清除', () => {
		store.createUser({ username: 'alice', password: 'h' });
		expect(store.getLoginAttempt('alice')).toBeNull();
		store.setLoginAttempt('alice', 3, null);
		expect(store.getLoginAttempt('alice')).toMatchObject({ username: 'alice', fails: 3, locked_until: null });
		// 达到阈值后写入锁定截止时间（upsert 覆盖）
		const until = Date.now() + 15 * 60_000;
		store.setLoginAttempt('alice', 0, until);
		expect(store.getLoginAttempt('alice')).toMatchObject({ fails: 0, locked_until: until });
		store.clearLoginAttempt('alice');
		expect(store.getLoginAttempt('alice')).toBeNull();
	});

	test('ownedGroupCount 统计用户拥有的分组数（删除保护依据）', () => {
		const alice = store.createUser({ username: 'alice', password: 'h' });
		store.createUser({ username: 'bob', password: 'h' });
		raw.prepare('INSERT INTO groups (name, owner_id) VALUES (?, ?)').run('team-a', alice.id);
		raw.prepare('INSERT INTO groups (name, owner_id) VALUES (?, ?)').run('team-b', alice.id);
		expect(store.ownedGroupCount(alice.id)).toBe(2);
	});

	test('deleteUserCascade 清理关联并保留其他用户与包登记', () => {
		const alice = store.createUser({ username: 'alice', password: 'h' });
		const bob = store.createUser({ username: 'bob', password: 'h' });
		// 包登记不挂用户；packages 仅 name/scope（旧库的 owner_id/group_id/access 死列已由迁移移除）
		raw.prepare("INSERT INTO packages (name) VALUES ('pkg')").run();
		const pkg = raw.prepare("SELECT id FROM packages WHERE name = 'pkg'").get() as { id: number };
		raw.prepare('INSERT INTO packages_access (package_id, user_id) VALUES (?, ?)').run(pkg.id, alice.id);
		raw.prepare('INSERT INTO packages_access (package_id, user_id) VALUES (?, ?)').run(pkg.id, bob.id);

		store.deleteUserCascade(alice.id);

		expect(store.findByUsername('alice')).toBeNull();
		expect(store.findByUsername('bob')).not.toBeNull();
		expect(raw.prepare('SELECT COUNT(*) AS n FROM packages_access WHERE user_id = ?').get(alice.id)).toEqual({
			n: 0,
		});
		// 包记录本身不受删除用户影响（旧版会把该用户的包 owner_id 置空，列已删除）
		expect(raw.prepare('SELECT COUNT(*) AS n FROM packages WHERE id = ?').get(pkg.id)).toEqual({ n: 1 });
		expect(raw.prepare('SELECT COUNT(*) AS n FROM packages_access').get()).toEqual({ n: 1 });
	});

	test('deleteUserCascade 清理登录失败计数与锁定窗口', () => {
		const alice = store.createUser({ username: 'alice', password: 'h' });
		store.setLoginAttempt('alice', 3, Date.now() + 60_000);
		expect(store.getLoginAttempt('alice')).toMatchObject({ fails: 3 });

		store.deleteUserCascade(alice.id);

		expect(store.findByUsername('alice')).toBeNull();
		expect(store.getLoginAttempt('alice')).toBeNull();
	});

	test('旧库升级：合并历史重复包行并把全量唯一索引重建为部分索引', () => {
		const kept = store.registerPackage('pkg');
		// 制造旧版状态：删掉部分唯一索引、插入重复包行、恢复旧式全量唯一索引
		raw.exec('DROP INDEX IF EXISTS "packages_name_null_scope_key"');
		raw.exec('DROP INDEX IF EXISTS "packages_access_package_id_user_id_key"');
		raw.exec("INSERT INTO packages (name, scope) VALUES ('pkg', NULL)");
		const duplicate = raw.prepare("SELECT id FROM packages WHERE name = 'pkg' ORDER BY id DESC LIMIT 1").get() as {
			id: number;
		};
		expect(duplicate.id).not.toBe(kept);
		raw.exec(
			'CREATE UNIQUE INDEX "packages_access_package_id_user_id_key" ON "packages_access"("package_id", "user_id")',
		);

		const reopened = new SqliteStore(`file:${dbPath}`);
		try {
			expect(raw.prepare("SELECT COUNT(*) AS n FROM packages WHERE name = 'pkg'").get()).toEqual({ n: 1 });
			expect(reopened.findPackageByName('pkg')?.id).toBe(kept);
			expect(
				raw
					.prepare(
						"SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'packages_access_package_id_user_id_key'",
					)
					.get(),
			).toMatchObject({ sql: expect.stringContaining('WHERE') });
			// 部分唯一索引生效：重复登记不再产生第二行
			expect(reopened.registerPackage('pkg')).toBe(kept);
		} finally {
			reopened.close();
		}
	});

	test('WAL 下 synchronous=NORMAL', () => {
		// pragma 是连接级设置，需查 store 自己的连接
		expect((store as unknown as { db: Database.Database }).db.pragma('synchronous', { simple: true })).toBe(1);
	});

	test('旧库（缺 password_changed_at、多出 email）打开时自动补列删列，不丢数据', () => {
		raw.close();
		const legacyPath = join(dir, 'legacy.db');
		const legacy = new Database(legacyPath);
		legacy.exec(
			"CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', email TEXT, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);",
		);
		legacy.prepare("INSERT INTO users (username, password) VALUES ('old-user', 'h')").run();
		legacy.close();

		const upgraded = new SqliteStore(`file:${legacyPath}`);
		try {
			const row = upgraded.findByUsername('old-user');
			expect(row).not.toBeNull();
			expect(row!.password_changed_at).toBeTruthy();
			const db = (upgraded as unknown as { db: Database.Database }).db;
			const columns = db.prepare("PRAGMA table_info('users')").all() as Array<{ name: string }>;
			expect(columns.map((column) => column.name)).not.toContain('email');
			// 幂等：再次打开不抛错
			upgraded.close();
			expect(() => new SqliteStore(`file:${legacyPath}`)).not.toThrow();
		} finally {
			upgraded.close();
		}
	});

	test('旧库升级：删除遗留 group_scopes 死表并为 packages_access.package_id 补级联外键', () => {
		raw.close();
		const legacyPath = join(dir, 'legacy-fk.db');
		const legacy = new Database(legacyPath);
		legacy.exec(
			"CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', password_changed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);",
		);
		legacy.exec(
			'CREATE TABLE packages (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, scope TEXT, owner_id INTEGER);',
		);
		legacy.exec(
			'CREATE TABLE packages_access (id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, package_id INTEGER NOT NULL, group_id INTEGER, user_id INTEGER NOT NULL);',
		);
		legacy.exec('CREATE TABLE group_scopes (id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER);');
		legacy.exec('CREATE TABLE group_scopes_users (id INTEGER PRIMARY KEY AUTOINCREMENT, group_id INTEGER);');
		legacy.prepare("INSERT INTO users (username, password) VALUES ('old-user', 'h')").run();
		legacy.prepare("INSERT INTO packages (name) VALUES ('pkg')").run();
		legacy.prepare('INSERT INTO packages_access (package_id, user_id) VALUES (1, 1)').run();
		legacy.close();

		const upgraded = new SqliteStore(`file:${legacyPath}`);
		try {
			const db = (upgraded as unknown as { db: Database.Database }).db;
			expect(
				db
					.prepare(
						"SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('group_scopes', 'group_scopes_users')",
					)
					.all(),
			).toEqual([]);
			const foreignKeys = db.prepare("PRAGMA foreign_key_list('packages_access')").all() as Array<{
				table: string;
				from: string;
				on_delete: string;
			}>;
			expect(
				foreignKeys.some(
					(fk) => fk.table === 'packages' && fk.from === 'package_id' && fk.on_delete === 'CASCADE',
				),
			).toBe(true);
			// 拷贝保留有效授权行
			expect(db.prepare('SELECT COUNT(*) AS n FROM packages_access').get()).toEqual({ n: 1 });
			// 级联生效：删包即清授权
			db.prepare("DELETE FROM packages WHERE name = 'pkg'").run();
			expect(db.prepare('SELECT COUNT(*) AS n FROM packages_access').get()).toEqual({ n: 0 });
		} finally {
			upgraded.close();
		}
	});

	test('migrate：非 duplicate 的加列失败必须向上抛出（不吞掉未知错误）', () => {
		raw.close();
		const originalExec = Database.prototype.exec;
		// 仅在 ALTER 时注入一次 I/O 错误，其余 DDL 正常执行，
		// 从而精确命中 migrate 的 catch 中“非 duplicate column”分支。
		const spy = jest.spyOn(Database.prototype, 'exec').mockImplementation(function (
			this: Database.Database,
			sql: string,
		) {
			if (/ALTER TABLE users ADD COLUMN/i.test(sql)) {
				throw new Error('SQLITE_IOERR: disk I/O error');
			}
			return originalExec.call(this, sql);
		});
		try {
			expect(() => new SqliteStore(`file:${join(dir, 'ioerr.db')}`)).toThrow(/disk I\/O error/);
		} finally {
			spy.mockRestore();
		}
	});

	test('updatePassword 会刷新 password_changed_at', () => {
		const alice = store.createUser({ username: 'alice', password: 'h' });
		raw.prepare("UPDATE users SET password_changed_at = '2000-01-01 00:00:00' WHERE id = ?").run(alice.id);
		store.updatePassword(alice.id, 'h2');
		expect(store.findByUsername('alice')!.password_changed_at).not.toBe('2000-01-01 00:00:00');
	});

	test('setDisabled / countEnabledAdmins：禁用标记与「启用中的」管理员计数', () => {
		const alice = store.createUser({ username: 'alice', password: 'h', role: 'admin' });
		store.createUser({ username: 'bob', password: 'h' });
		expect(store.countEnabledAdmins()).toBe(1);

		const at = new Date().toISOString();
		store.setDisabled(alice.id, at);
		expect(store.findByUsername('alice')!.disabled_at).toBe(at);
		expect(store.countEnabledAdmins()).toBe(0);
		// listUsers 同步暴露该列（供管理界面展示）
		const listed = store.listUsers().find((row) => row.username === 'alice')!;
		expect(listed.disabled_at).toBe(at);

		store.setDisabled(alice.id, null);
		expect(store.findByUsername('alice')!.disabled_at).toBeNull();
		expect(store.countEnabledAdmins()).toBe(1);
	});

	test('countEnabledAdmins 不计入被禁用的 root/admin', () => {
		const root = store.createUser({ username: 'root', password: 'h', role: 'root' });
		store.createUser({ username: 'alice', password: 'h', role: 'admin' });
		expect(store.countEnabledAdmins()).toBe(2);
		store.setDisabled(root.id, new Date().toISOString());
		expect(store.countEnabledAdmins()).toBe(1);
	});

	test('isLastEnabledAdmin：唯一启用管理员（含 root）判定，已禁用不占名额', () => {
		const root = store.createUser({ username: 'root', password: 'h', role: 'root' });
		expect(store.isLastEnabledAdmin(store.findByUsername('root')!)).toBe(true);

		const alice = store.createUser({ username: 'alice', password: 'h', role: 'admin' });
		expect(store.isLastEnabledAdmin(store.findByUsername('root')!)).toBe(false);
		expect(store.isLastEnabledAdmin(store.findByUsername('alice')!)).toBe(false);

		// 普通用户永远不算「最后一名管理员」
		store.createUser({ username: 'bob', password: 'h' });
		expect(store.isLastEnabledAdmin(store.findByUsername('bob')!)).toBe(false);

		// 已禁用的管理员被降级 / 删除不应再触发保护
		store.setDisabled(root.id, new Date().toISOString());
		expect(store.isLastEnabledAdmin(store.findByUsername('root')!)).toBe(false);
		expect(alice.id).toBeGreaterThan(0);
	});

	test('旧库缺 disabled_at 列时自动补列且幂等', () => {
		raw.close();
		const legacyPath = join(dir, 'legacy-disabled.db');
		const legacy = new Database(legacyPath);
		legacy.exec(
			"CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);",
		);
		legacy.prepare("INSERT INTO users (username, password) VALUES ('old-user', 'h')").run();
		legacy.close();

		const upgraded = new SqliteStore(`file:${legacyPath}`);
		try {
			const db = (upgraded as unknown as { db: Database.Database }).db;
			const columns = db.prepare("PRAGMA table_info('users')").all() as Array<{ name: string }>;
			expect(columns.map((column) => column.name)).toContain('disabled_at');
			// 旧数据视为启用
			expect(upgraded.findByUsername('old-user')!.disabled_at).toBeNull();
			upgraded.close();
			// 幂等：再次打开不抛错
			expect(() => new SqliteStore(`file:${legacyPath}`)).not.toThrow();
		} finally {
			upgraded.close();
		}
	});

	test('backupTo：生成一致副本；目标已存在时抛错', () => {
		store.createUser({ username: 'alice', password: 'h', role: 'admin' });
		store.createUser({ username: 'bob', password: 'h' });
		const backupDir = mkdtempSync(join(tmpdir(), 'auth-sqlite-backup-'));
		// 路径含单引号：验证 SQL 字面量转义
		const quotedDir = join(backupDir, "o'brien");
		rmSync(quotedDir, { recursive: true, force: true });
		mkdirSync(quotedDir, { recursive: true });
		const target = join(quotedDir, 'snapshot.db');
		try {
			store.backupTo(target);
			const copy = new Database(target, { readonly: true });
			expect((copy.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n).toBe(2);
			expect(
				(copy.prepare('SELECT username FROM users ORDER BY id').all() as Array<{ username: string }>).map(
					(r) => r.username,
				),
			).toEqual(['alice', 'bob']);
			copy.close();
			// 目标已存在 → SQLite 拒绝覆盖
			expect(() => store.backupTo(target)).toThrow();
		} finally {
			rmSync(backupDir, { recursive: true, force: true });
		}
	});

	test('listRecentAuditEvents / deleteAuditEventsBefore：升序导出与按日清理', () => {
		store.recordAuditEvent('old.event', { username: 'alice' });
		store.recordAuditEvent('new.event', { username: 'bob' });
		raw.prepare("UPDATE audit_events SET created_at = '2020-06-01 10:00:00' WHERE event = 'old.event'").run();
		expect(store.listRecentAuditEvents(50).map((row) => row.event)).toEqual(['old.event', 'new.event']);

		const deleted = store.deleteAuditEventsBefore('2021-01-01');
		expect(deleted).toBe(1);
		expect(store.listRecentAuditEvents(50).map((row) => row.event)).toEqual(['new.event']);
		// 幂等：再清一次不再删
		expect(store.deleteAuditEventsBefore('2021-01-01')).toBe(0);
		// 当天记录保留（边界语义：删除早于该日 00:00 的）
		store.recordAuditEvent('edge.event');
		raw.prepare("UPDATE audit_events SET created_at = date('now') || ' 12:00:00' WHERE event = 'edge.event'").run();
		const today = new Date().toISOString().slice(0, 10);
		expect(store.deleteAuditEventsBefore(today)).toBe(0);
		expect(store.listRecentAuditEvents(50).some((row) => row.event === 'edge.event')).toBe(true);
	});

	test('listRecentAuditEvents 只取最近 N 条并保持升序（上限由 SQL 保证）', () => {
		store.recordAuditEvent('e1');
		store.recordAuditEvent('e2');
		store.recordAuditEvent('e3');
		const rows = store.listRecentAuditEvents(2);
		expect(rows.map((row) => row.event)).toEqual(['e2', 'e3']);
		expect(store.listRecentAuditEvents(0)).toEqual([]);
	});

	test('lockedAccounts：失败计数与锁定中账号', () => {
		store.createUser({ username: 'alice', password: 'h' });
		store.createUser({ username: 'bob', password: 'h' });
		expect(store.lockedAccounts()).toEqual([]);
		store.setLoginAttempt('alice', 3, null);
		expect(store.lockedAccounts()).toEqual([{ username: 'alice', fails: 3, locked_until: null }]);
		const until = Date.now() + 10 * 60_000;
		store.setLoginAttempt('alice', 0, until);
		expect(store.lockedAccounts()).toEqual([{ username: 'alice', fails: 0, locked_until: until }]);
		store.clearLoginAttempt('alice');
		expect(store.lockedAccounts()).toEqual([]);
		// 不存在的用户名不会出现在结果里
		store.setLoginAttempt('ghost', 5, null);
		expect(store.lockedAccounts()).toEqual([]);
	});

	test('邀请码：创建 / 查询 / 列表 / 撤销 / 消费与过期', () => {
		const alice = store.createUser({ username: 'alice', password: 'h', role: 'admin' });
		const bob = store.createUser({ username: 'bob', password: 'h' });
		expect(store.getInvite('nope')).toBeNull();
		expect(store.findUsableInvite('nope')).toBeNull();
		expect(store.listInvites()).toEqual([]);

		const invite = store.createInvite('code-1', alice.id, {
			note: 'for bob',
			expiresAt: new Date(Date.now() + 86_400_000),
		});
		expect(invite).toMatchObject({
			code: 'code-1',
			note: 'for bob',
			used_at: null,
			used_by: null,
			created_by: alice.id,
		});
		expect(store.findUsableInvite('code-1')?.code).toBe('code-1');
		store.createInvite('code-2', alice.id);
		expect(
			store
				.listInvites()
				.map((row) => row.code)
				.sort(),
		).toEqual(['code-1', 'code-2']);
		expect(() => store.createInvite('code-1', alice.id)).toThrow(/UNIQUE constraint failed/);

		// 消费：仅一次成功
		expect(store.markInviteUsed('code-1', bob.id)).toBe(true);
		expect(store.markInviteUsed('code-1', bob.id)).toBe(false);
		expect(store.getInvite('code-1')).toMatchObject({ used_at: expect.any(String), used_by: bob.id });
		expect(store.findUsableInvite('code-1')).toBeNull();

		// 过期码不可用
		store.createInvite('expired', alice.id, { expiresAt: new Date(Date.now() - 1000) });
		expect(store.findUsableInvite('expired')).toBeNull();

		// 撤销
		expect(store.revokeInvite('code-2')).toBe(true);
		expect(store.revokeInvite('code-2')).toBe(false);
		expect(
			store
				.listInvites()
				.map((row) => row.code)
				.sort(),
		).toEqual(['code-1', 'expired']);
	});

	test('deleteUserCascade 同时回收其创建的邀请码', () => {
		const alice = store.createUser({ username: 'alice', password: 'h', role: 'admin' });
		store.createInvite('by-alice', alice.id);
		store.deleteUserCascade(alice.id);
		expect(store.getInvite('by-alice')).toBeNull();
	});

	test('withTransaction 整批提交；fn 抛错则整体回滚', () => {
		store.withTransaction(() => {
			store.createUser({ username: 'alice', password: 'h1', role: 'user' });
			store.createUser({ username: 'bob', password: 'h2', role: 'user' });
		});
		expect(store.countUsers()).toBe(2);

		expect(() =>
			store.withTransaction(() => {
				store.createUser({ username: 'carol', password: 'h3', role: 'user' });
				throw new Error('boom');
			}),
		).toThrow('boom');
		// carol 所在批次整体回滚，不留半套写入
		expect(store.countUsers()).toBe(2);
		expect(store.findByUsername('carol')).toBeNull();
	});
});
