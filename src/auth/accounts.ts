import { getInternalError } from '@verdaccio/commons-api';
import type { AuthCallback } from '@verdaccio/types';
import { checkPassword, hashPassword } from '../password';
import { describePasswordIssues } from '../password/issues';
import type { AuthServiceOptions } from './types';
import { findUserByCredentials, resolveAccountBlock } from './shared';
import { recordFailedAttempt } from './lockout';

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
	const {
		store,
		logger,
		t,
		audit,
		passwordSecret,
		passwordIterations,
		passwordPolicy,
		passwordMaxAgeDays,
		maxLoginFailures,
		lockoutMinutes,
	} = options;
	return (user: string, password: string, newPassword: string, cb: AuthCallback): void => {
		try {
			const record = findUserByCredentials(store, user, password, passwordSecret);
			if (!record) {
				// 旧口令错误与登录失败同口径累计（仅对存在的账号）：否则改密入口可无限试旧口令。
				// maxLoginFailures<=0 时 recordFailedAttempt 内部直接返回，不写库。
				if (store.findByUsername(user) !== null) {
					recordFailedAttempt(store, user, store.getLoginAttempt(user), {
						maxLoginFailures,
						lockoutMinutes,
					});
				}
				logger.warn({ username: user }, `[auth-sqlite] ${t('log.changepwd.rejected', { username: user })}`);
				cb(getInternalError(t('error.generic')), false);
				return;
			}
			// 状态复检：被禁用的账号不允许自助改密。
			// 注意口令过期**不在此拦截**——changePassword 正是解除过期的唯一自助途径，
			// 若一并拦掉将造成「过期 → 必须改密 → 又不给改密」的死锁。
			if (resolveAccountBlock(record, passwordMaxAgeDays) === 'disabled') {
				logger.warn({ username: user }, `[auth-sqlite] ${t('log.auth.disabled', { username: user })}`);
				audit('auth.disabled', { username: user });
				cb(getInternalError(t('error.account_disabled')), false);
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
			// 改密成功即清除残留的失败计数与锁定窗口：锁定期间改密是账号自救的唯一出路，
			// 成功后应立即解除，避免下次登录仍被未过期的锁定挡住。
			store.clearLoginAttempt(record.username);
			audit('password.changed', { username: user });
			succeed(cb);
		} catch (error) {
			logger.error({ error, username: user }, `[auth-sqlite] ${t('log.changepwd.failed', { username: user })}`);
			cb(getInternalError(t('error.generic')), false);
		}
	};
}
