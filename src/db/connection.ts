import Database from 'better-sqlite3';
import { INDEX_SQL, PARTIAL_INDEX_SQL, SCHEMA_SQL } from '../schema';

/**
 * 打开 SQLite 连接并应用幂等 DDL 与增量迁移。
 *
 * - WAL + busy_timeout=5000：读不被写阻塞、偶发锁等待而非直接报错；
 *   WAL 下 synchronous=NORMAL 安全性足够且写入更快（:memory: 库保持 memory，无副作用）。
 * - 地址允许 `file:` 前缀，相对路径以进程 cwd 为基准（与 Verdaccio 运行时一致）。
 * @param url SQLite 地址，例如 file:./data/verdaccio.db
 */
export function openDatabase(url: string): Database.Database {
	const db = new Database(url.replace(/^file:/, ''));
	db.pragma('foreign_keys = ON');
	db.pragma('journal_mode = WAL');
	db.pragma('busy_timeout = 5000');
	db.pragma('synchronous = NORMAL');
	db.exec(SCHEMA_SQL);
	migrate(db);
	return db;
}

/**
 * 旧库增量升级（幂等）：CREATE ... IF NOT EXISTS 无法给已有表加列，
 * 因此新增列在此 ALTER；重复执行时忽略 duplicate column 错误。
 * 需要先看数据再决定的特殊索引（部分唯一索引）也在此创建。
 */
function migrate(db: Database.Database): void {
	try {
		// SQLite 不允许 ALTER ADD COLUMN 使用非常量默认值；
		// 先以常量占位，再把旧行回填为其创建时间（新策略从升级时刻起算无意义）
		db.exec("ALTER TABLE users ADD COLUMN password_changed_at DATETIME NOT NULL DEFAULT '1970-01-01 00:00:00'");
		db.exec("UPDATE users SET password_changed_at = created_at WHERE password_changed_at = '1970-01-01 00:00:00'");
	} catch (error) {
		// 不能依赖 instanceof Error：Jest 复用 worker 进程时，测试文件与源码可能处于
		// 不同 vm realm，better-sqlite3 抛出的 SqliteError 未必 instanceof Error。
		// 直接对错误字符串匹配，语义等价且跨 realm 稳定。
		if (!/duplicate column/i.test(String(error))) {
			throw error;
		}
	}
	// 账号禁用标记（可空列，无需回填）：旧库 ALTER 补列，重复执行忽略 duplicate column
	try {
		db.exec('ALTER TABLE users ADD COLUMN disabled_at DATETIME');
	} catch (error) {
		if (!/duplicate column/i.test(String(error))) {
			throw error;
		}
	}
	dropLegacyTables(db);
	dropLegacyUsersEmail(db);
	rebuildPackagesAccessForeignKey(db);
	consolidateDuplicatePackages(db);
	ensurePartialUniqueIndexes(db);
}

/**
 * 清理历史遗留死表：早期设计里分组维度 scope 权限（group_scopes /
 * group_scopes_users）从未被写入或读取，README 也已声明废弃，升级时直接删除。
 */
function dropLegacyTables(db: Database.Database): void {
	db.exec('DROP TABLE IF EXISTS "group_scopes_users"');
	db.exec('DROP TABLE IF EXISTS "group_scopes"');
}

/**
 * 移除 users.email 半成品字段：该列只在管理台展示、从不参与认证或审计，
 * 且允许 NULL 的唯一索引语义含混。旧库升级时删索引再删列（幂等）。
 */
function dropLegacyUsersEmail(db: Database.Database): void {
	db.exec('DROP INDEX IF EXISTS "users_email_key"');
	const columns = db.prepare("PRAGMA table_info('users')").all() as Array<{ name: string }>;
	if (columns.some((column) => column.name === 'email')) {
		db.exec('ALTER TABLE "users" DROP COLUMN "email"');
	}
}

/**
 * 给 packages_access.package_id 补外键（ON DELETE CASCADE）：
 * 早期 DDL 未声明该外键，包行被手工清理后可能留下指向不存在包的授权行。
 * CREATE TABLE IF NOT EXISTS 无法改已有表，故重建表并拷贝数据；
 * package_id 已悬空的行视为不可达数据直接丢弃。仅当缺少外键时执行。
 */
function rebuildPackagesAccessForeignKey(db: Database.Database): void {
	const foreignKeys = db.prepare("PRAGMA foreign_key_list('packages_access')").all() as Array<{
		table: string;
		from: string;
	}>;
	if (foreignKeys.some((fk) => fk.table === 'packages' && fk.from === 'package_id')) {
		return;
	}
	db.exec(`
CREATE TABLE "packages_access_new" (
    "id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    "package_id" INTEGER NOT NULL,
    "group_id" INTEGER,
    "user_id" INTEGER NOT NULL,
    CONSTRAINT "packages_access_group_id_fkey" FOREIGN KEY ("group_id") REFERENCES "groups" ("id") ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT "packages_access_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users" ("id") ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT "packages_access_package_id_fkey" FOREIGN KEY ("package_id") REFERENCES "packages" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
INSERT INTO "packages_access_new" ("id", "package_id", "group_id", "user_id")
    SELECT "id", "package_id", "group_id", "user_id"
    FROM "packages_access"
    WHERE EXISTS (SELECT 1 FROM "packages" WHERE "packages"."id" = "packages_access"."package_id");
DROP TABLE "packages_access";
ALTER TABLE "packages_access_new" RENAME TO "packages_access";`);
	// 重建表会带走其全部索引（含唯一索引），此处按当前结构定义整体重建
	db.exec(INDEX_SQL);
}

/**
 * 合并历史重复包行：早期 registerPackage 在 scope 为 NULL 时既不判重也不命中
 * ON CONFLICT，同名包可能累积多行。此处把授权行迁到同名的最小 id 后删掉多余行，
 * 使用户可见行为收敛到同一行（findPackageByName 固定取最小 id）。
 */
function consolidateDuplicatePackages(db: Database.Database): void {
	const duplicates = db
		.prepare(
			`SELECT p.id AS id, k.keep_id AS keepId
			 FROM packages p
			 JOIN (
			   SELECT name, MIN(id) AS keep_id FROM packages WHERE scope IS NULL
			   GROUP BY name HAVING COUNT(*) > 1
			 ) k ON k.name = p.name
			 WHERE p.scope IS NULL AND p.id <> k.keep_id`,
		)
		.all() as Array<{ id: number; keepId: number }>;
	for (const { id, keepId } of duplicates) {
		// 与保留行重复的授权直接丢弃，其余迁移过去
		db.prepare(
			`DELETE FROM packages_access
			 WHERE package_id = ?
			   AND EXISTS (
			     SELECT 1 FROM packages_access keep
			     WHERE keep.package_id = ? AND keep.user_id = packages_access.user_id
			       AND keep.group_id IS NOT DISTINCT FROM packages_access.group_id
			   )`,
		).run(id, keepId);
		db.prepare('UPDATE packages_access SET package_id = ? WHERE package_id = ?').run(keepId, id);
		db.prepare('DELETE FROM packages WHERE id = ?').run(id);
	}
}

/**
 * 创建依赖「当前无重复」的部分唯一索引（无法放进幂等 DDL，故在迁移中创建）：
 * - packages(name) WHERE scope IS NULL：让 NULL scope 的登记真正幂等；
 * - packages_access(package_id, user_id) WHERE group_id IS NULL：只约束用户直授，
 *   分组授权行的 user_id 是拥有者占位，不应参与该唯一性。
 */
function ensurePartialUniqueIndexes(db: Database.Database): void {
	const legacy = db
		.prepare(
			"SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'packages_access_package_id_user_id_key'",
		)
		.get() as { sql: string } | undefined;
	// 旧版为全量唯一索引，会误伤分组授权行，需先删再建为部分索引
	if (legacy && !/WHERE/i.test(legacy.sql)) {
		db.exec('DROP INDEX "packages_access_package_id_user_id_key"');
	}
	db.exec(PARTIAL_INDEX_SQL);
}
