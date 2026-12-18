import Database from 'better-sqlite3';
import { openDatabase } from '../db/connection';

/**
 * 增量迁移的失败语义：duplicate column 可忽略，其余错误必须向上抛出。
 */
describe('openDatabase 增量迁移', () => {
	test('disabled_at 补列遇到非 duplicate 错误时向上抛出', () => {
		const original = Database.prototype.exec;
		const spy = jest.spyOn(Database.prototype, 'exec').mockImplementation(function (
			this: Database.Database,
			sql: string,
		) {
			if (sql.includes('ADD COLUMN disabled_at')) {
				throw new Error('disk I/O error');
			}
			return original.call(this, sql);
		} as typeof original);
		try {
			expect(() => openDatabase('file::memory:')).toThrow(/disk I\/O error/);
		} finally {
			spy.mockRestore();
		}
	});
});
