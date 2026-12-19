import { GROUPS_TABLE_SQL } from './tables/groups';
import { INVITES_TABLE_SQL } from './tables/invites';
import { PACKAGES_TABLE_SQL } from './tables/packages';
import { SECURITY_TABLE_SQL } from './tables/security';
import { USERS_TABLE_SQL } from './tables/users';
import { INDEX_SQL } from './indexes';

export { INDEX_SQL, PARTIAL_INDEX_SQL, GROUP_USERS_GROUP_ID_INDEX_SQL } from './indexes';

/**
 * SQLite 结构定义（幂等 DDL）。
 *
 * 插件与本地管理命令共用：首次打开数据库时执行一次（CREATE ... IF NOT EXISTS），
 * 因此空库会在启动时自动就绪；连接层随后运行 `migrate()` 处理旧库升级
 * （删遗留表、删 users.email、重建 packages_access 外键、合并重复包名、补部分唯一索引）。
 *
 * 不含 `PARTIAL_INDEX_SQL`：部分唯一索引需在旧库合并去重之后创建，
 * 由连接层在 migrate 阶段执行（见 `src/db/connection.ts`）。
 *
 * 历史版本创建的数据库文件可直接沿用，但可能需要一次性迁移，
 * 各实体的 DDL 拆在 `tables/`，索引集中在 `indexes.ts`。
 */
export const SCHEMA_SQL = [
	USERS_TABLE_SQL,
	GROUPS_TABLE_SQL,
	PACKAGES_TABLE_SQL,
	SECURITY_TABLE_SQL,
	INVITES_TABLE_SQL,
	INDEX_SQL,
].join('\n');
