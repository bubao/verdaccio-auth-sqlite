import type { SqliteStore, UserRow } from '../db';

/**
 * 按用户名 + 明文口令查找用户。
 * @param store 数据访问层（findByCredentials 内部完成常量时间校验）
 * @param username 登录用户名
 * @param password 明文口令
 * @param secret PBKDF2 pepper（配置 password_secret）
 * @returns 匹配的用户记录；用户不存在或口令错误时返回 null
 */
export function findUserByCredentials(
	store: SqliteStore,
	username: string,
	password: string,
	secret: string,
): UserRow | null {
	return store.findByCredentials(username, password, secret);
}
