import type Database from 'better-sqlite3';
import type { InviteRow } from '../types';

/** 邀请码域查询：创建、消费与撤销。 */
export interface InviteQueries {
	createInvite(code: string, createdBy: number, options?: { note?: string; expiresAt?: Date }): InviteRow;
	getInvite(code: string): InviteRow | null;
	listInvites(): InviteRow[];
	revokeInvite(code: string): boolean;
	findUsableInvite(code: string): InviteRow | null;
	markInviteUsed(code: string, userId: number): boolean;
}

export function createInviteQueries(db: Database.Database): InviteQueries {
	const getInvite = (code: string): InviteRow | null => {
		const row = db.prepare('SELECT * FROM invites WHERE "code" = ?').get(code) as InviteRow | undefined;
		return row ?? null;
	};

	return {
		/**
		 * 创建一次性邀请码。
		 * @param code 邀请码（由调用方生成并保证唯一）
		 * @param createdBy 创建者用户 ID（须存在）
		 */
		createInvite(code, createdBy, options?) {
			db.prepare('INSERT INTO invites ("code", "note", "expires_at", "created_by") VALUES (?, ?, ?, ?)').run(
				code,
				options?.note ?? null,
				options?.expiresAt ? options.expiresAt.toISOString() : null,
				createdBy,
			);
			return getInvite(code) as InviteRow;
		},

		/** 按码查询邀请。 */
		getInvite,

		/** 全部邀请（按创建时间倒序）。 */
		listInvites() {
			return db.prepare('SELECT * FROM invites ORDER BY created_at DESC, "code" ASC').all() as InviteRow[];
		},

		/**
		 * 撤销邀请码。
		 * @returns 是否删除成功
		 */
		revokeInvite(code) {
			return db.prepare('DELETE FROM invites WHERE "code" = ?').run(code).changes === 1;
		},

		/**
		 * 未使用且未过期的邀请码；不存在/已用/过期返回 null。
		 */
		findUsableInvite(code) {
			const row = getInvite(code);
			if (!row || row.used_at !== null) {
				return null;
			}
			if (row.expires_at !== null && new Date(row.expires_at).getTime() < Date.now()) {
				return null;
			}
			return row;
		},

		/**
		 * 原子消费邀请码：仅当仍未使用时置为已用。
		 * @returns 是否抢到（false 表示并发下已被用掉）
		 */
		markInviteUsed(code, userId) {
			return (
				db
					.prepare(
						'UPDATE invites SET used_at = CURRENT_TIMESTAMP, used_by = ? WHERE "code" = ? AND used_at IS NULL',
					)
					.run(userId, code).changes === 1
			);
		},
	};
}
