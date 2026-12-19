import Database from 'better-sqlite3';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDatabase } from '../db/connection';

/**
 * 增量迁移的失败语义：duplicate column 可忽略，其余错误必须向上抛出。
 */
describe('openDatabase 增量迁移', () => {
	test('disabled_at 补列遇到非 duplicate 错误时向上抛出', () => {
		const original = Database.prototype.exec;
		const spy = jest.spyOn(Database.prototype, 'exec').mockImplementation(function (
			this: Database.Database,
			sql: string,
		) {
			if (sql.includes('ADD COLUMN disabled_at')) {
				throw new Error('disk I/O error');
			}
			return original.call(this, sql);
		} as typeof original);
		try {
			expect(() => openDatabase('file::memory:')).toThrow(/disk I\/O error/);
		} finally {
			spy.mockRestore();
		}
	});
});

/**
 * 旧库默认值修复与索引补齐：在临时目录构造「升级前形状」的真实 SQLite 文件，
 * 经 openDatabase 迁移后断言结构与数据都符合新契约。
 */
describe('openDatabase 旧库结构修复', () => {
	let dir: string;
	let dbPath: string;

	beforeEach(() => {
		dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-migrate-'));
		dbPath = join(dir, 'legacy.db');
	});

	afterEach(() => {
		rmSync(dbPath, { force: true });
		rmSync(`${dbPath}-wal`, { force: true });
		rmSync(`${dbPath}-shm`, { force: true });
		rmSync(dir, { recursive: true, force: true });
	});

	/** 造出 password_changed_at 默认值为 1970 的早期 users 表（含一行历史数据） */
	function seedLegacyUsers(): void {
		const legacy = new Database(dbPath);
		legacy.exec(`
			CREATE TABLE "users" (
				"id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
				"username" TEXT NOT NULL,
				"password" TEXT NOT NULL,
				"role" TEXT NOT NULL DEFAULT 'user',
				"password_changed_at" DATETIME NOT NULL DEFAULT '1970-01-01 00:00:00',
				"created_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
				"updated_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
			);
			INSERT INTO "users" ("username", "password", "role", "created_at")
				VALUES ('legacy', 'pw', 'admin', '2024-01-02 03:04:05');
		`);
		legacy.close();
	}

	function usersColumns(db: Database.Database): Array<{ name: string; dflt_value: string | null }> {
		return db.prepare("PRAGMA table_info('users')").all() as Array<{
			name: string;
			dflt_value: string | null;
		}>;
	}

	test('遗留 1970 默认值经迁移重建为 CURRENT_TIMESTAMP，数据保留且外键干净', () => {
		seedLegacyUsers();
		const db = openDatabase(`file:${dbPath}`);
		try {
			const column = usersColumns(db).find((item) => item.name === 'password_changed_at');
			expect(column?.dflt_value).toBe('CURRENT_TIMESTAMP');

			const row = db
				.prepare('SELECT username, role, password_changed_at FROM users WHERE username = ?')
				.get('legacy') as { username: string; role: string; password_changed_at: string };
			// 1970 占位值按 created_at 回填（回填先于默认值修复执行）
			expect(row.password_changed_at).toBe('2024-01-02 03:04:05');

			// 省略该列插入应使用新默认而非 1970（SQLite CURRENT_TIMESTAMP 产无时区 UTC 文本）
			db.prepare("INSERT INTO users (username, password) VALUES ('fresh', 'pw')").run();
			const fresh = db.prepare('SELECT password_changed_at FROM users WHERE username = ?').get('fresh') as {
				password_changed_at: string;
			};
			expect(fresh.password_changed_at).not.toBe('1970-01-01 00:00:00');
			expect(fresh.password_changed_at).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);

			expect(db.prepare('PRAGMA foreign_key_check').all()).toEqual([]);
			// 唯一索引随表重建恢复
			expect(
				db
					.prepare(
						"SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'index' AND name = 'users_username_key'",
					)
					.get(),
			).toEqual({ n: 1 });
		} finally {
			db.close();
		}
	});

	test('已是 CURRENT_TIMESTAMP 默认时迁移不重建、不改写数据', () => {
		const seed = new Database(dbPath);
		seed.exec(`
			CREATE TABLE "users" (
				"id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
				"username" TEXT NOT NULL,
				"password" TEXT NOT NULL,
				"role" TEXT NOT NULL DEFAULT 'user',
				"disabled_at" DATETIME,
				"password_changed_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
				"created_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
				"updated_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
			);
			INSERT INTO "users" ("username", "password", "password_changed_at")
				VALUES ('keep', 'pw', '2025-06-07 08:09:10');
		`);
		seed.close();

		const db = openDatabase(`file:${dbPath}`);
		try {
			const row = db.prepare('SELECT password_changed_at FROM users WHERE username = ?').get('keep') as {
				password_changed_at: string;
			};
			expect(row.password_changed_at).toBe('2025-06-07 08:09:10');
			const column = usersColumns(db).find((item) => item.name === 'password_changed_at');
			expect(column?.dflt_value).toBe('CURRENT_TIMESTAMP');
		} finally {
			db.close();
		}
	});

	test('默认值重建后若存在悬空外键行则抛错（不静默留下坏数据）', () => {
		const seed = new Database(dbPath);
		seed.pragma('foreign_keys = OFF');
		// 造表时未开外键约束，人为写入一条指向不存在用户的 groups.owner_id
		seed.exec(`
			CREATE TABLE "users" (
				"id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
				"username" TEXT NOT NULL,
				"password" TEXT NOT NULL,
				"role" TEXT NOT NULL DEFAULT 'user',
				"disabled_at" DATETIME,
				"password_changed_at" DATETIME NOT NULL DEFAULT '1970-01-01 00:00:00',
				"created_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
				"updated_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
			);
			CREATE TABLE "groups" (
				"id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
				"name" TEXT NOT NULL,
				"owner_id" INTEGER NOT NULL,
				CONSTRAINT "groups_owner_id_fkey" FOREIGN KEY ("owner_id") REFERENCES "users" ("id")
					ON DELETE RESTRICT ON UPDATE CASCADE
			);
			INSERT INTO "users" ("username", "password") VALUES ('real', 'pw');
			INSERT INTO "groups" ("name", "owner_id") VALUES ('orphan', 999);
		`);
		seed.close();

		expect(() => openDatabase(`file:${dbPath}`)).toThrow(/外键校验失败/);
	});

	test('packages_access 外键重建中途失败整体回滚，不留半套表', () => {
		const seed = new Database(dbPath);
		seed.exec(`
		CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', disabled_at DATETIME, password_changed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);
		CREATE TABLE groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);
		CREATE TABLE packages (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, scope TEXT);
		CREATE TABLE packages_access (id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, package_id INTEGER NOT NULL, group_id INTEGER, user_id INTEGER NOT NULL);
		INSERT INTO users (username, password) VALUES ('u1', 'pw');
		INSERT INTO packages (name) VALUES ('pkg');
		INSERT INTO packages_access (package_id, user_id) VALUES (1, 1);
	`);
		seed.close();

		const original = Database.prototype.exec;
		const spy = jest.spyOn(Database.prototype, 'exec').mockImplementation(function (
			this: Database.Database,
			sql: string,
		) {
			if (sql.includes('DROP TABLE "packages_access"')) {
				throw new Error('disk I/O error');
			}
			return original.call(this, sql);
		} as typeof original);
		try {
			expect(() => openDatabase(`file:${dbPath}`)).toThrow(/disk I\/O error/);
		} finally {
			spy.mockRestore();
		}

		// 事务回滚：旧表与数据原样保留，且不残留 packages_access_new
		const after = new Database(dbPath);
		try {
			const tables = after.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{
				name: string;
			}>;
			const names = tables.map((row) => row.name);
			expect(names).toContain('packages_access');
			expect(names).not.toContain('packages_access_new');
			expect(after.prepare('SELECT COUNT(*) AS n FROM packages_access').get()).toEqual({ n: 1 });
		} finally {
			after.close();
		}
	});

	test('旧库自动补上 group_users(group_id) 索引', () => {
		seedLegacyUsers();
		const db = openDatabase(`file:${dbPath}`);
		try {
			expect(
				db
					.prepare(
						"SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'index' AND name = 'group_users_group_id_key'",
					)
					.get(),
			).toEqual({ n: 1 });
		} finally {
			db.close();
		}
	});

	/** 造出含历史死列的旧库：packages.group_id/owner_id/access、group_users.role */
	function seedLegacyDeadColumns(): void {
		const legacy = new Database(dbPath);
		legacy.pragma('foreign_keys = OFF');
		legacy.exec(`
			CREATE TABLE "users" (
				"id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
				"username" TEXT NOT NULL,
				"password" TEXT NOT NULL,
				"role" TEXT NOT NULL DEFAULT 'user',
				"created_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
				"updated_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
			);
			CREATE TABLE "groups" (
				"id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
				"name" TEXT NOT NULL,
				"owner_id" INTEGER NOT NULL,
				CONSTRAINT "groups_owner_id_fkey" FOREIGN KEY ("owner_id") REFERENCES "users" ("id")
					ON DELETE RESTRICT ON UPDATE CASCADE
			);
			CREATE TABLE "group_users" (
				"id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
				"user_id" INTEGER NOT NULL,
				"group_id" INTEGER NOT NULL,
				"role" TEXT NOT NULL DEFAULT 'owner',
				CONSTRAINT "group_users_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users" ("id"),
				CONSTRAINT "group_users_group_id_fkey" FOREIGN KEY ("group_id") REFERENCES "groups" ("id")
			);
			CREATE TABLE "packages" (
				"id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
				"name" TEXT NOT NULL,
				"scope" TEXT,
				"group_id" INTEGER,
				"owner_id" INTEGER,
				"access" TEXT NOT NULL DEFAULT '$all',
				CONSTRAINT "packages_group_id_fkey" FOREIGN KEY ("group_id") REFERENCES "groups" ("id"),
				CONSTRAINT "packages_owner_id_fkey" FOREIGN KEY ("owner_id") REFERENCES "users" ("id")
			);
			INSERT INTO "users" ("username", "password") VALUES ('alice', 'pw');
			INSERT INTO "groups" ("name", "owner_id") VALUES ('team-a', 1);
			INSERT INTO "group_users" ("user_id", "group_id", "role") VALUES (1, 1, 'owner');
			INSERT INTO "packages" ("name", "scope", "group_id", "owner_id") VALUES ('pkg', '@myorg', 1, 1);
		`);
		legacy.close();
	}

	test('遗留死列经迁移移除：packages 重建、group_users 删列，数据保留且外键干净', () => {
		seedLegacyDeadColumns();
		const db = openDatabase(`file:${dbPath}`);
		try {
			const packageNames = (db.prepare("PRAGMA table_info('packages')").all() as Array<{ name: string }>).map(
				(column) => column.name,
			);
			expect(packageNames).toEqual(['id', 'name', 'scope']);
			const memberNames = (db.prepare("PRAGMA table_info('group_users')").all() as Array<{ name: string }>).map(
				(column) => column.name,
			);
			expect(memberNames).toEqual(['id', 'user_id', 'group_id']);

			const row = db.prepare('SELECT name, scope FROM packages WHERE id = 1').get() as {
				name: string;
				scope: string;
			};
			expect(row).toEqual({ name: 'pkg', scope: '@myorg' });
			// 重建带走索引后按当前定义恢复
			expect(
				db
					.prepare(
						"SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'index' AND name = 'packages_name_scope_key'",
					)
					.get(),
			).toEqual({ n: 1 });
			expect(db.prepare('PRAGMA foreign_key_check').all()).toEqual([]);
		} finally {
			db.close();
		}
	});

	test('死列清理可重复执行（第二次打开不再触发重建/删列）', () => {
		seedLegacyDeadColumns();
		const first = openDatabase(`file:${dbPath}`);
		first.close();
		const second = openDatabase(`file:${dbPath}`);
		try {
			const packageNames = (second.prepare("PRAGMA table_info('packages')").all() as Array<{ name: string }>).map(
				(column) => column.name,
			);
			expect(packageNames).toEqual(['id', 'name', 'scope']);
			expect(second.prepare('SELECT COUNT(*) AS n FROM packages').get()).toEqual({ n: 1 });
			expect(second.prepare('PRAGMA foreign_key_check').all()).toEqual([]);
		} finally {
			second.close();
		}
	});

	test('死列清理后外键校验发现遗留孤儿行 → 抛错（保险丝分支）', () => {
		seedLegacyDeadColumns();
		// group_users 指向不存在的 user：清理阶段只拷贝 packages，孤儿行仍在，
		// 全库 foreign_key_check 必须非空并抛错。
		const orphan = new Database(dbPath);
		orphan.pragma('foreign_keys = OFF');
		orphan.exec('INSERT INTO group_users (user_id, group_id) VALUES (999, 1)');
		orphan.close();

		expect(() => openDatabase(`file:${dbPath}`)).toThrow(/packages 死列清理后外键校验失败/);
	});

	test('packages_access 外键重建后发现孤儿引用 → 抛错（保险丝分支）', () => {
		const seed = new Database(dbPath);
		seed.exec(`
		CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', disabled_at DATETIME, password_changed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);
		CREATE TABLE groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);
		CREATE TABLE packages (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, scope TEXT);
		CREATE TABLE packages_access (id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, package_id INTEGER NOT NULL, group_id INTEGER, user_id INTEGER NOT NULL);
		INSERT INTO users (username, password) VALUES ('u1', 'pw');
		INSERT INTO groups (name) VALUES ('g1');
		INSERT INTO packages (name) VALUES ('pkg');
		INSERT INTO packages_access (package_id, group_id, user_id) VALUES (1, 999, 1);
	`);
		seed.close();

		// rebuildPackagesAccessForeignKey 只按 package_id EXISTS 过滤，group_id 孤儿
		// 会拷进新表，重建后 foreign_key_check 非空即抛错。
		expect(() => openDatabase(`file:${dbPath}`)).toThrow(/packages_access 外键重建后校验失败/);
	});

	test('空库创建即带 group_users(group_id) 索引与 CURRENT_TIMESTAMP 默认', () => {
		const empty = join(dir, 'empty.db');
		const db = openDatabase(`file:${empty}`);
		try {
			expect(
				db
					.prepare(
						"SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'index' AND name = 'group_users_group_id_key'",
					)
					.get(),
			).toEqual({ n: 1 });
			const column = usersColumns(db).find((item) => item.name === 'password_changed_at');
			expect(column?.dflt_value).toBe('CURRENT_TIMESTAMP');
		} finally {
			db.close();
		}
	});
});
