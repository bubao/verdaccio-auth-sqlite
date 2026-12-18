import { getInternalError } from '@verdaccio/commons-api';
import type { AuthCallback } from '@verdaccio/types';
import { checkPassword, hashPassword } from '../password';
import { describePasswordIssues } from '../password/issues';
import type { AuthServiceOptions } from './types';
import { findUserByCredentials } from './shared';

/**
 * verdaccio 运行时对 adduser/changePassword 成功回传 true，而 AuthCallback 只声明了 string[] | false。
 * 按真实回调签名回传空分组数组（运行时按 truthiness 判定成功），不再伪造 string 类型。
 * @param cb 认证结果回调
 */
function succeed(cb: AuthCallback): void {
	cb(null, []);
}

/**
 * 创建注册函数：已存在同名用户时失败；角色固定为普通用户 `user`（最小权限）。
 * `allow_registration: false` 时提交的「口令」必须是未使用且未过期的一次性邀请码，
 * 开户成功后原子标记已用，并发抢用则回滚新建账号。
 */
export function createAdduser(options: AuthServiceOptions) {
	const { store, logger, t, audit, passwordSecret, passwordIterations, allowRegistration, passwordPolicy } = options;
	return (user: string, password: string, cb: AuthCallback): void => {
		// allow_registration=false 时仍可凭一次性邀请码开户：此时明文口令即邀请码本身
		let inviteCode: string | null = null;
		if (allowRegistration) {
			const check = checkPassword(password, passwordPolicy);
			if (!check.ok) {
				const reasons = describePasswordIssues(t, check.issues);
				logger.warn(
					{ username: user, reasons },
					`[auth-sqlite] ${t('log.adduser.policy', { username: user })}`,
				);
				cb(getInternalError(t('error.policy', { reasons })), false);
				return;
			}
		} else {
			const invite = store.findUsableInvite(password);
			if (!invite) {
				logger.warn({ username: user }, `[auth-sqlite] ${t('log.adduser.disabled', { username: user })}`);
				cb(getInternalError(t('error.registration_disabled')), false);
				return;
			}
			inviteCode = invite.code;
		}
		try {
			const exists = store.findByUsername(user);
			if (exists) {
				logger.warn({ username: user }, `[auth-sqlite] ${t('log.adduser.exists', { username: user })}`);
				cb(getInternalError(t('error.user_exists')), false);
				return;
			}
			const created = store.createUser({
				username: user,
				password: hashPassword(password, passwordSecret, passwordIterations),
				role: 'user',
			});
			if (inviteCode !== null && !store.markInviteUsed(inviteCode, created.id)) {
				// 并发下邀请码被抢先消费：回滚刚创建的账号
				store.deleteUserCascade(created.id);
				logger.warn({ username: user, code: inviteCode }, `[auth-sqlite] ${t('log.adduser.raced')}`);
				cb(getInternalError(t('error.invite_raced')), false);
				return;
			}
			if (inviteCode !== null) {
				audit('invite.used', { username: user, detail: { code: inviteCode } });
			}
			logger.info({ username: user }, `[auth-sqlite] ${t('log.adduser.created', { username: user })}`);
			audit('user.created', { username: user });
			succeed(cb);
		} catch (error) {
			logger.error({ error, username: user }, `[auth-sqlite] ${t('log.adduser.failed', { username: user })}`);
			cb(getInternalError(t('error.generic')), false);
		}
	};
}

/** 创建改密函数：先校验旧口令，再写入新口令（新旧相同与策略不符均被拒绝）。 */
export function createChangePassword(options: AuthServiceOptions) {
	const { store, logger, t, audit, passwordSecret, passwordIterations, passwordPolicy } = options;
	return (user: string, password: string, newPassword: string, cb: AuthCallback): void => {
		try {
			const record = findUserByCredentials(store, user, password, passwordSecret);
			if (!record) {
				logger.warn({ username: user }, `[auth-sqlite] ${t('log.changepwd.rejected', { username: user })}`);
				cb(getInternalError(t('error.generic')), false);
				return;
			}
			if (newPassword === password) {
				logger.warn({ username: user }, `[auth-sqlite] ${t('log.changepwd.same', { username: user })}`);
				cb(getInternalError(t('error.password_same')), false);
				return;
			}
			const check = checkPassword(newPassword, passwordPolicy);
			if (!check.ok) {
				const reasons = describePasswordIssues(t, check.issues);
				logger.warn(
					{ username: user, reasons },
					`[auth-sqlite] ${t('log.changepwd.policy', { username: user })}`,
				);
				cb(getInternalError(t('error.policy', { reasons })), false);
				return;
			}
			store.updatePassword(record.id, hashPassword(newPassword, passwordSecret, passwordIterations));
			audit('password.changed', { username: user });
			succeed(cb);
		} catch (error) {
			logger.error({ error, username: user }, `[auth-sqlite] ${t('log.changepwd.failed', { username: user })}`);
			cb(getInternalError(t('error.generic')), false);
		}
	};
}
