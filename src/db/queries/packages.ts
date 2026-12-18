import type Database from 'better-sqlite3';
import type { PackageDefaultPolicy, PackageGrantRow, UserRow } from '../types';

/** packages_access 表行（授权记录） */
interface PackageAccessRow {
	user_id: number;
	group_id: number | null;
}

/** packages 表行（授权登记项，name 可以是精确包名或 `@scope/*` 通配模式） */
interface PackageEntryRow {
	id: number;
	name: string;
}

/**
 * 包名与授权登记项的匹配：精确相等，或模式以 `*` 结尾时按前缀匹配。
 * 例如 `@org/*` 命中 `@org/a`、`@org/b`，但不命中 `@other/a` 或 `@org`。
 */
export function matchesPackagePattern(pattern: string, packageName: string): boolean {
	if (pattern === packageName) {
		return true;
	}
	return pattern.endsWith('*') && packageName.startsWith(pattern.slice(0, -1));
}

/** 包授权域查询：包登记、用户/分组授权与判定。 */
export interface PackageQueries {
	registerPackage(name: string): number;
	findPackageByName(name: string): { id: number } | null;
	grantPackageToUser(packageId: number, userId: number): void;
	grantPackageToGroup(packageId: number, groupId: number): void;
	revokePackageFromUser(packageId: number, userId: number): void;
	revokePackageFromGroup(packageId: number, groupId: number): void;
	listPackageGrants(packageName?: string): PackageGrantRow[];
	/**
	 * 判定用户是否有权访问该包。
	 *
	 * 命中精确登记或 `@scope/*` 通配登记的授权记录时，要求用户直授或所属分组命中
	 * （多条命中登记取并集：任一命中即放行）；没有任何带授权记录的登记项时，
	 * 回落 `defaultPolicy`（缺省 allow，与历史行为一致）。
	 */
	isPackageGranted(user: UserRow, packageName: string, defaultPolicy?: PackageDefaultPolicy): boolean;
}

export function createPackageQueries(db: Database.Database): PackageQueries {
	return {
		/**
		 * 登记包（不存在则创建），返回 packages.id。
		 */
		registerPackage(name) {
			const existing = db
				.prepare('SELECT id FROM packages WHERE name = ? AND scope IS NULL ORDER BY id LIMIT 1')
				.get(name) as { id: number } | undefined;
			if (existing) {
				return existing.id;
			}
			db.prepare('INSERT INTO packages (name) VALUES (?) ON CONFLICT("name", "scope") DO NOTHING').run(name);
			const row = db
				.prepare('SELECT id FROM packages WHERE name = ? AND scope IS NULL ORDER BY id LIMIT 1')
				.get(name) as { id: number };
			return row.id;
		},

		/**
		 * 按名称查找已登记的包。
		 * @returns 包行；不存在返回 null
		 */
		findPackageByName(name) {
			const row = db
				.prepare('SELECT id FROM packages WHERE name = ? AND scope IS NULL ORDER BY id LIMIT 1')
				.get(name) as { id: number } | undefined;
			return row ?? null;
		},

		/**
		 * 授予用户对该包的访问权（重复授予幂等）。
		 */
		grantPackageToUser(packageId, userId) {
			db.prepare('INSERT OR IGNORE INTO packages_access (package_id, group_id, user_id) VALUES (?, NULL, ?)').run(
				packageId,
				userId,
			);
		},

		/**
		 * 授予分组对该包的访问权（重复授予幂等）；登记人取分组拥有者以满足非空约束。
		 * @throws 分组不存在时抛出 Error
		 */
		grantPackageToGroup(packageId, groupId) {
			const group = db.prepare('SELECT owner_id FROM groups WHERE id = ? LIMIT 1').get(groupId) as
				{ owner_id: number } | undefined;
			if (!group) {
				throw new Error(`分组 id=${groupId} 不存在`);
			}
			db.prepare('INSERT OR IGNORE INTO packages_access (package_id, group_id, user_id) VALUES (?, ?, ?)').run(
				packageId,
				groupId,
				group.owner_id,
			);
		},

		/** 撤销用户的包授权。 */
		revokePackageFromUser(packageId, userId) {
			db.prepare('DELETE FROM packages_access WHERE package_id = ? AND user_id = ? AND group_id IS NULL').run(
				packageId,
				userId,
			);
		},

		/** 撤销分组的包授权。 */
		revokePackageFromGroup(packageId, groupId) {
			db.prepare('DELETE FROM packages_access WHERE package_id = ? AND group_id = ?').run(packageId, groupId);
		},

		/**
		 * 包授权明细（管理命令展示用）。
		 * @param packageName 可选：只看某个包
		 * @returns 授权行数组（分组授权行的 username 为登记人=组拥有者）
		 */
		listPackageGrants(packageName?) {
			const sql =
				'SELECT p.name AS package, u.username AS username, g.name AS "group" FROM packages_access pa ' +
				'JOIN packages p ON p.id = pa.package_id ' +
				'LEFT JOIN users u ON u.id = pa.user_id ' +
				'LEFT JOIN groups g ON g.id = pa.group_id' +
				(packageName !== undefined ? ' WHERE p.name = ?' : '') +
				' ORDER BY p.name ASC, u.username ASC, g.name ASC';
			return (
				packageName !== undefined ? db.prepare(sql).all(packageName) : db.prepare(sql).all()
			) as PackageGrantRow[];
		},

		/**
		 * 包级授权：命中精确登记或 `@scope/*` 通配登记的授权记录时，要求用户直授或
		 * 所属分组命中（多条命中登记取并集）；没有任何带授权的登记项时按 defaultPolicy。
		 */
		isPackageGranted(user, packageName, defaultPolicy: PackageDefaultPolicy = 'allow') {
			const entries = db
				.prepare('SELECT id, name FROM packages WHERE scope IS NULL ORDER BY id')
				.all() as PackageEntryRow[];
			const matchedIds = entries
				.filter((entry) => matchesPackagePattern(entry.name, packageName))
				.map((entry) => entry.id);
			if (matchedIds.length === 0) {
				return defaultPolicy === 'allow';
			}
			const placeholders = matchedIds.map(() => '?').join(', ');
			const grants = db
				.prepare(`SELECT user_id, group_id FROM packages_access WHERE package_id IN (${placeholders})`)
				.all(...matchedIds) as PackageAccessRow[];
			if (grants.length === 0) {
				// 登记了但没有授权记录：不形成约束，回落默认策略
				return defaultPolicy === 'allow';
			}
			if (grants.some((grant) => grant.user_id === user.id && grant.group_id === null)) {
				return true;
			}
			const groupIds = Array.from(
				new Set(grants.map((grant) => grant.group_id).filter((groupId): groupId is number => groupId !== null)),
			);
			if (groupIds.length === 0) {
				return false;
			}
			const groupPlaceholders = groupIds.map(() => '?').join(', ');
			const hit = db
				.prepare(`SELECT 1 FROM group_users WHERE user_id = ? AND group_id IN (${groupPlaceholders}) LIMIT 1`)
				.get(user.id, ...groupIds);
			return Boolean(hit);
		},
	};
}
