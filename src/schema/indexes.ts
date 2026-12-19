/** 唯一约束与范围查询索引（与建表语句分离，便于整体审阅） */
export const GROUP_USERS_GROUP_ID_INDEX_SQL =
	'CREATE INDEX IF NOT EXISTS "group_users_group_id_key" ON "group_users"("group_id")';

export const INDEX_SQL = `
CREATE INDEX IF NOT EXISTS "audit_events_created_at_key" ON "audit_events"("created_at");
CREATE UNIQUE INDEX IF NOT EXISTS "groups_name_key" ON "groups"("name");
CREATE UNIQUE INDEX IF NOT EXISTS "users_username_key" ON "users"("username");
CREATE UNIQUE INDEX IF NOT EXISTS "group_users_user_id_group_id_key" ON "group_users"("user_id", "group_id");
${GROUP_USERS_GROUP_ID_INDEX_SQL};
CREATE UNIQUE INDEX IF NOT EXISTS "packages_name_scope_key" ON "packages"("name", "scope");
CREATE UNIQUE INDEX IF NOT EXISTS "packages_access_package_id_group_id_key" ON "packages_access"("package_id", "group_id");`;

/**
 * 部分唯一索引：语义依赖「执行瞬间无重复数据」，因此不放进幂等 DDL，
 * 由连接层在旧库合并之后创建（见 `src/db/connection.ts`）。
 */
export const PARTIAL_INDEX_SQL = `
CREATE UNIQUE INDEX IF NOT EXISTS "packages_name_null_scope_key" ON "packages"("name") WHERE "scope" IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS "packages_access_package_id_user_id_key" ON "packages_access"("package_id", "user_id") WHERE "group_id" IS NULL;`;
