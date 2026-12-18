-- verdaccio-auth-sqlite 手工初始化脚本。
-- 由 src/schema 的 SCHEMA_SQL + PARTIAL_INDEX_SQL 生成（测试会校验语句集合一致），请勿手改正文。
-- 通常无需执行：插件与管理命令打开数据库时会自动运行同一段幂等 DDL。
-- 仅当需要提前建表（如审计、只读副本初始化）时使用：
--   sqlite3 /var/lib/verdaccio/data/verdaccio.db < scripts/init.sql

CREATE TABLE IF NOT EXISTS "users" (
    "id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    "username" TEXT NOT NULL,
    "password" TEXT NOT NULL,
    "role" TEXT NOT NULL DEFAULT 'user',
    "disabled_at" DATETIME,
    "password_changed_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "created_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "groups" (
    "id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    "name" TEXT NOT NULL,
    "owner_id" INTEGER NOT NULL,
    "disabled" BOOLEAN NOT NULL DEFAULT false,
    "created_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "groups_owner_id_fkey" FOREIGN KEY ("owner_id") REFERENCES "users" ("id") ON DELETE RESTRICT ON UPDATE CASCADE
);

CREATE TABLE IF NOT EXISTS "group_users" (
    "id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    "user_id" INTEGER NOT NULL,
    "group_id" INTEGER NOT NULL,
    "role" TEXT NOT NULL DEFAULT 'owner',
    CONSTRAINT "group_users_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users" ("id") ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT "group_users_group_id_fkey" FOREIGN KEY ("group_id") REFERENCES "groups" ("id") ON DELETE RESTRICT ON UPDATE CASCADE
);

CREATE TABLE IF NOT EXISTS "packages" (
    "id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    "name" TEXT NOT NULL,
    "scope" TEXT,
    "group_id" INTEGER,
    "owner_id" INTEGER,
    "access" TEXT NOT NULL DEFAULT '$all',
    CONSTRAINT "packages_group_id_fkey" FOREIGN KEY ("group_id") REFERENCES "groups" ("id") ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT "packages_owner_id_fkey" FOREIGN KEY ("owner_id") REFERENCES "users" ("id") ON DELETE SET NULL ON UPDATE CASCADE
);

CREATE TABLE IF NOT EXISTS "packages_access" (
    "id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    "package_id" INTEGER NOT NULL,
    "group_id" INTEGER,
    "user_id" INTEGER NOT NULL,
    CONSTRAINT "packages_access_package_id_fkey" FOREIGN KEY ("package_id") REFERENCES "packages" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "packages_access_group_id_fkey" FOREIGN KEY ("group_id") REFERENCES "groups" ("id") ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT "packages_access_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users" ("id") ON DELETE RESTRICT ON UPDATE CASCADE
);

CREATE TABLE IF NOT EXISTS "login_attempts" (
    "username" TEXT NOT NULL PRIMARY KEY,
    "fails" INTEGER NOT NULL DEFAULT 0,
    "locked_until" INTEGER,
    "updated_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "audit_events" (
    "id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    "event" TEXT NOT NULL,
    "username" TEXT,
    "package" TEXT,
    "detail" TEXT,
    "created_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "invites" (
    "code" TEXT NOT NULL PRIMARY KEY,
    "note" TEXT,
    "used_at" DATETIME,
    "used_by" INTEGER,
    "expires_at" DATETIME,
    "created_by" INTEGER NOT NULL,
    "created_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "invites_used_by_fkey" FOREIGN KEY ("used_by") REFERENCES "users" ("id") ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT "invites_created_by_fkey" FOREIGN KEY ("created_by") REFERENCES "users" ("id") ON DELETE RESTRICT ON UPDATE CASCADE
);

CREATE INDEX IF NOT EXISTS "audit_events_created_at_key" ON "audit_events"("created_at");
CREATE UNIQUE INDEX IF NOT EXISTS "groups_name_key" ON "groups"("name");
CREATE UNIQUE INDEX IF NOT EXISTS "users_username_key" ON "users"("username");
CREATE UNIQUE INDEX IF NOT EXISTS "group_users_user_id_group_id_key" ON "group_users"("user_id", "group_id");
CREATE UNIQUE INDEX IF NOT EXISTS "packages_name_scope_key" ON "packages"("name", "scope");
CREATE UNIQUE INDEX IF NOT EXISTS "packages_access_package_id_group_id_key" ON "packages_access"("package_id", "group_id");

CREATE UNIQUE INDEX IF NOT EXISTS "packages_name_null_scope_key" ON "packages"("name") WHERE "scope" IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS "packages_access_package_id_user_id_key" ON "packages_access"("package_id", "user_id") WHERE "group_id" IS NULL;
