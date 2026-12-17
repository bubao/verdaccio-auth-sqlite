import * as crypto from 'crypto';

const PBKDF2_ITERATIONS = 10000;
const PBKDF2_KEY_LENGTH = 64;
const PBKDF2_DIGEST = 'sha512';

/**
 * 使用固定密钥做 PBKDF2。secret 为空时明文返回，仅供测试环境。
 */
export function hashPassword(password: string, secret: string): string {
	if (secret.length === 0) {
		return password;
	}
	return crypto
		.pbkdf2Sync(password, secret, PBKDF2_ITERATIONS, PBKDF2_KEY_LENGTH, PBKDF2_DIGEST)
		.toString('hex');
}
