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
