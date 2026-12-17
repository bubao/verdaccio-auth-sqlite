import Database from 'better-sqlite3';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { SqliteStore } from '../db';
import { SCHEMA_SQL } from '../schema';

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
		expect(store.findByCredentials('alice', 'hash-a')?.id).toBe(1);
		expect(store.findByCredentials('alice', 'wrong')).toBeNull();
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
		expect(store.findByCredentials('a', 'new-hash')).not.toBeNull();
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
		raw.prepare('INSERT INTO packages_access (package_id, group_id, user_id) VALUES (?, ?, ?)').run(pkg.id, group.id, owner.id);
		expect(store.isPackageGranted(alice, 'pkg')).toBe(true);
		const bob = store.createUser({ username: 'bob', password: 'h' });
		expect(store.isPackageGranted(bob, 'pkg')).toBe(false);
	});

	test('分组：创建 / 查询 / 重命名 / 成员维护', () => {
		const alice = store.createUser({ username: 'alice', password: 'h', role: 'admin' });
		const bob = store.createUser({ username: 'bob', password: 'h' });
		store.createGroup('team-a', alice.id);
		expect(store.listGroups().map(group => group.name)).toEqual(['team-a']);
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
		expect(raw.prepare('SELECT COUNT(*) AS n FROM packages_access WHERE user_id = ? AND group_id IS NULL').get(alice.id)).toMatchObject({ n: 0 });
	});

	test('listUsers 按 id 升序返回摘要且不含口令', () => {
		store.createUser({ username: 'alice', password: 'hash-a', role: 'admin' });
		store.createUser({ username: 'bob', password: 'hash-b', role: 'user' });
		const rows = store.listUsers();
		expect(rows.map(row => row.username)).toEqual(['alice', 'bob']);
		expect(rows[0]).toMatchObject({ id: 1, role: 'admin' });
		expect(rows[0]).not.toHaveProperty('password');
	});

	test('scripts/init.sql 与 src/schema.ts 的 DDL 语句集合一致（防双写漂移）', () => {
		const initSql = readFileSync(resolve(__dirname, '..', '..', 'scripts', 'init.sql'), 'utf8');
		const normalize = (sql: string) =>
			sql
				.split(';')
				.map(part => part.replace(/--[^\n]*/g, ' '))
				.map(part => part.replace(/\s+/g, ' ').trim())
				.filter(Boolean)
				.sort();
		expect(normalize(initSql)).toEqual(normalize(SCHEMA_SQL));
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
		expect(store.listAuditEvents(1)[0]).toMatchObject({ event: 'custom.event', username: null, package: null, detail: null });
		store.recordAuditEvent('auth.success', { username: 'alice' });
		store.recordAuditEvent('access.denied', { username: 'alice', packageName: 'pkg', detail: { reason: 'no grant' } });
		const rows = store.listAuditEvents();
		expect(rows).toHaveLength(3);
		expect(rows[0]).toMatchObject({ event: 'access.denied', username: 'alice', package: 'pkg' });
		expect(JSON.parse(rows[0].detail!)).toEqual({ reason: 'no grant' });
		expect(rows[1].event).toBe('auth.success');
		expect(rows[2].event).toBe('custom.event');
		store.recordAuditEvent('auth.failure', { username: 'bob', detail: { fails: 3 } });
		expect(store.listAuditEvents(1)).toHaveLength(1);
		expect(store.listAuditEvents(2).map(row => row.event)).toEqual(['auth.failure', 'access.denied']);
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

	test('deleteUserCascade 清理关联并保留其他用户', () => {
		const alice = store.createUser({ username: 'alice', password: 'h' });
		const bob = store.createUser({ username: 'bob', password: 'h' });
		raw.prepare("INSERT INTO packages (name, owner_id) VALUES ('pkg', ?)").run(alice.id);
		const pkg = raw.prepare("SELECT id FROM packages WHERE name = 'pkg'").get() as { id: number };
		raw.prepare('INSERT INTO packages_access (package_id, user_id) VALUES (?, ?)').run(pkg.id, alice.id);
		raw.prepare('INSERT INTO packages_access (package_id, user_id) VALUES (?, ?)').run(pkg.id, bob.id);

		store.deleteUserCascade(alice.id);

		expect(store.findByUsername('alice')).toBeNull();
		expect(store.findByUsername('bob')).not.toBeNull();
		expect(raw.prepare('SELECT COUNT(*) AS n FROM packages_access WHERE user_id = ?').get(alice.id)).toEqual({ n: 0 });
		expect(raw.prepare('SELECT owner_id FROM packages WHERE id = ?').get(pkg.id)).toEqual({ owner_id: null });
		expect(raw.prepare('SELECT COUNT(*) AS n FROM packages_access').get()).toEqual({ n: 1 });
	});
});
