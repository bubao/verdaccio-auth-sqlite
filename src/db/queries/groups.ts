import type Database from 'better-sqlite3';
import type { GroupRow } from '../types';

/** 分组域查询：分组维护、成员管理与删除级联。 */
export interface GroupQueries {
	ownedGroupCount(userId: number): number;
	createGroup(name: string, ownerId: number): GroupRow;
	findGroupByName(name: string): GroupRow | null;
	renameGroup(id: number, name: string): void;
	listGroups(): GroupRow[];
	groupMembers(groupId: number): string[];
	addGroupMember(groupId: number, userId: number): void;
	removeGroupMember(groupId: number, userId: number): void;
	deleteGroupCascade(groupId: number): void;
}

export function createGroupQueries(db: Database.Database): GroupQueries {
	return {
		/**
		 * 用户拥有的分组数量（删除用户前的保护检查）。
		 */
		ownedGroupCount(userId) {
			return (db.prepare('SELECT COUNT(*) AS n FROM groups WHERE owner_id = ?').get(userId) as { n: number }).n;
		},

		/**
		 * 新建分组。
		 * @throws 组名已存在时抛出 UNIQUE constraint 错误
		 */
		createGroup(name, ownerId) {
			return db
				.prepare('INSERT INTO groups (name, owner_id) VALUES (?, ?) RETURNING *')
				.get(name, ownerId) as GroupRow;
		},

		/**
		 * 按名称查找分组。
		 * @returns 分组行；不存在返回 null
		 */
		findGroupByName(name) {
			const row = db.prepare('SELECT * FROM groups WHERE name = ? LIMIT 1').get(name) as GroupRow | undefined;
			return row ?? null;
		},

		/**
		 * 重命名分组。
		 * @param id 分组 ID
		 * @param name 新组名（唯一）
		 */
		renameGroup(id, name) {
			db.prepare('UPDATE groups SET name = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(name, id);
		},

		/** 全部分组列表（按 id 升序）。 */
		listGroups() {
			return db.prepare('SELECT * FROM groups ORDER BY id ASC').all() as GroupRow[];
		},

		/**
		 * 分组成员的用户名列表（按用户 id 升序）。
		 */
		groupMembers(groupId) {
			const rows = db
				.prepare(
					'SELECT u.username AS username FROM group_users gu JOIN users u ON u.id = gu.user_id WHERE gu.group_id = ? ORDER BY u.id ASC',
				)
				.all(groupId) as Array<{ username: string }>;
			return rows.map((row) => row.username);
		},

		/**
		 * 添加分组成员（重复添加会触发唯一约束）。
		 */
		addGroupMember(groupId, userId) {
			db.prepare('INSERT INTO group_users (user_id, group_id) VALUES (?, ?)').run(userId, groupId);
		},

		/** 移除分组成员。 */
		removeGroupMember(groupId, userId) {
			db.prepare('DELETE FROM group_users WHERE group_id = ? AND user_id = ?').run(groupId, userId);
		},

		/**
		 * 删除分组并清理关联（事务）：分组成员与分组授权行；
		 * packages / packages_access 上的 group_id 由外键 ON DELETE SET NULL 自动置空。
		 */
		deleteGroupCascade(groupId) {
			const cleanup = db.transaction((id: number) => {
				db.prepare('DELETE FROM group_users WHERE group_id = ?').run(id);
				// 显式删除分组授权行；否则外键 SET NULL 会把它们静默转成拥有者直授
				db.prepare('DELETE FROM packages_access WHERE group_id = ?').run(id);
				db.prepare('DELETE FROM groups WHERE id = ?').run(id);
			});
			cleanup(groupId);
		},
	};
}
