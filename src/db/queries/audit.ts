import type Database from 'better-sqlite3';
import type { AuditEventRow } from '../types';

/** 审计域查询：事件写入、查询、导出与按日清理。 */
export interface AuditQueries {
	recordAuditEvent(
		event: string,
		fields?: { username?: string; packageName?: string; detail?: Record<string, unknown> },
	): void;
	listAuditEvents(limit?: number): AuditEventRow[];
	listAllAuditEvents(): AuditEventRow[];
	deleteAuditEventsBefore(dateStr: string): number;
}

export function createAuditQueries(db: Database.Database): AuditQueries {
	return {
		/**
		 * 记录一条审计事件。写库失败不抛错（由调用方包裹），避免影响主流程。
		 * @param event 事件名（如 auth.success / access.denied）
		 * @param fields 用户名、包名与附加详情（序列化为 JSON 存入 detail）
		 */
		recordAuditEvent(event, fields = {}) {
			db.prepare('INSERT INTO audit_events (event, username, package, detail) VALUES (?, ?, ?, ?)').run(
				event,
				fields.username ?? null,
				fields.packageName ?? null,
				fields.detail === undefined ? null : JSON.stringify(fields.detail),
			);
		},

		/**
		 * 最近的审计事件（按时间倒序，默认 50 条）。
		 */
		listAuditEvents(limit = 50) {
			return db.prepare('SELECT * FROM audit_events ORDER BY id DESC LIMIT ?').all(limit) as AuditEventRow[];
		},

		/** 全量审计（导出用，按时间升序）。 */
		listAllAuditEvents() {
			return db.prepare('SELECT * FROM audit_events ORDER BY id ASC').all() as AuditEventRow[];
		},

		/**
		 * 清理早于指定日期的审计事件（created_at 为 UTC 文本，与 'YYYY-MM-DD' 直接比较）。
		 * @param dateStr 'YYYY-MM-DD'；当天记录保留
		 * @returns 删除的行数
		 */
		deleteAuditEventsBefore(dateStr) {
			return db.prepare('DELETE FROM audit_events WHERE created_at < ?').run(dateStr).changes;
		},
	};
}
