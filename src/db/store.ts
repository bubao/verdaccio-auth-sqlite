import type Database from 'better-sqlite3';
import { openDatabase } from './connection';
import { createUserQueries, type UserQueries } from './queries/users';
import { createGroupQueries, type GroupQueries } from './queries/groups';
import { createPackageQueries, type PackageQueries } from './queries/packages';
import { createAuditQueries, type AuditQueries } from './queries/audit';
import { createInviteQueries, type InviteQueries } from './queries/invites';
import { createSecurityQueries, type SecurityQueries } from './queries/security';

/**
 * better-sqlite3 封装的数据访问层。
 *
 * 插件运行时与本地管理命令（scripts/users.mjs）共用同一个实现：
 * 打开连接时执行幂等 DDL（空库自动建表），之后所有语句参数化执行，
 * 避免 SQL 注入。地址唯一来源是 verdaccio 配置里的 url。
 *
 * 实现按领域拆到 `queries/`，这里只负责连接生命周期并把各领域查询组合到实例上，
 * 对外保持既有方法 API 不变（`store.findByUsername(...)` 等）。
 */
// 查询方法以 Object.assign mixin 到实例（见构造函数），类型侧用同名 interface
// 合并补全实例形状，从而对外仍是单一 SqliteStore 类型；二者同名是刻意设计。
// eslint-disable-next-line @typescript-eslint/no-unsafe-declaration-merging
export interface SqliteStore
	extends UserQueries, GroupQueries, PackageQueries, AuditQueries, InviteQueries, SecurityQueries {}

// eslint-disable-next-line @typescript-eslint/no-unsafe-declaration-merging
export class SqliteStore {
	private readonly db: Database.Database;

	public constructor(url: string) {
		this.db = openDatabase(url);
		Object.assign(
			this,
			createUserQueries(this.db),
			createGroupQueries(this.db),
			createPackageQueries(this.db),
			createAuditQueries(this.db),
			createInviteQueries(this.db),
			createSecurityQueries(this.db),
		);
	}

	/** 关闭连接（进程退出由系统回收，一般无需调用） */
	public close(): void {
		this.db.close();
	}

	/**
	 * 在单个写事务内执行 fn；fn 抛错则整体回滚，不留下半批写入。
	 * 供批量入口（CLI user:import）保证「要么整批生效、要么一条不动」。
	 */
	public withTransaction<T>(fn: () => T): T {
		return this.db.transaction(fn)();
	}

	/**
	 * 在线热备：VACUUM INTO 生成一致性快照副本，不阻塞当前连接的读写。
	 * @param targetPath 目标文件路径（不得已存在，否则 SQLite 报错）
	 */
	public backupTo(targetPath: string): void {
		// VACUUM INTO 不支持参数化占位符，路径需按 SQL 字面量规则转义单引号
		const literal = targetPath.replace(/'/g, "''");
		this.db.exec(`VACUUM INTO '${literal}'`);
	}
}
