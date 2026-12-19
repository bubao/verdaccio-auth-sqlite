/** packages / packages_access 表：包登记与授权记录 */
export const PACKAGE_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS "packages" (
    "id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    "name" TEXT NOT NULL,
    "scope" TEXT
);`;

export const PACKAGES_ACCESS_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS "packages_access" (
    "id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    "package_id" INTEGER NOT NULL,
    "group_id" INTEGER,
    "user_id" INTEGER NOT NULL,
    CONSTRAINT "packages_access_package_id_fkey" FOREIGN KEY ("package_id") REFERENCES "packages" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "packages_access_group_id_fkey" FOREIGN KEY ("group_id") REFERENCES "groups" ("id") ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT "packages_access_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users" ("id") ON DELETE RESTRICT ON UPDATE CASCADE
);`;

/** 建表 DDL 组合（供 SCHEMA_SQL 使用，保持与拆分前一致） */
export const PACKAGES_TABLE_SQL = `${PACKAGE_TABLE_SQL}\n${PACKAGES_ACCESS_TABLE_SQL}`;
