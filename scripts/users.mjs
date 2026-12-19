#!/usr/bin/env node
/**
 * verdaccio-auth-sqlite 用户管理命令（增 / 查 / 删 / 改 / 角色）。
 *
 * 与插件共用 lib/ 下的 SqliteStore / hashPassword / 角色常量，保证口令哈希、
 * SQL 逻辑与运行时认证完全一致。命令直接使用现有编译产物 lib/，不重复构建
 * （pnpm install 的 prepare 与发布前的 prepack 已负责构建；产物缺失会提示）。
 *
 * 权限模型（基于库内 users.role）：
 * - `admin`（以及历史默认值 `root`）为管理员，其余为普通用户；
 * - 任何 user:* 操作都需以管理员身份执行：--as <admin> 并校验其口令与角色；
 * - 数据库为空时，第一个创建的用户自动成为 admin；
 * - 管理员可授予/撤销他人 admin（set-role）；系统始终保留至少一名管理员。
 *
 * 用法：
 *   pnpm user:add <username> [--db file:./data/verdaccio.db] [--secret <salt>]
 *                          [--password <pw>] [--role admin|user]
 *   pnpm user:list  [--db ...]
 *   pnpm user:get <username> [--db ...]
 *   pnpm user:passwd <username> [--db ...] [--secret <salt>] [--password <pw>]
 *   pnpm user:set-role <username> <admin|user> [--db ...]
 *   pnpm user:disable <username> [--db ...]   禁用用户（禁止其登录与管理操作）
 *   pnpm user:enable <username> [--db ...]    恢复已禁用的用户
 *   pnpm user:remove <username> [--db ...] [--force] [--purge-tokens <storage-dir>]
 *
 * 分组与包授权（同样需 --as <admin>）：
 *   pnpm group:add <name> [--owner <username>]
 *   pnpm group:rename <old> <new>
 *   pnpm group:remove <name> [--force]
 *   pnpm group:list
 *   pnpm group:members <name>
 *   pnpm group:add-member <group> <username>
 *   pnpm group:remove-member <group> <username>
 *   pnpm grant <package> user:<name>|group:<name>
 *   pnpm revoke <package> user:<name>|group:<name>
 *   pnpm pkg:list [package]
 *   pnpm audit:list [limit]
 *   pnpm audit:export [--out file] [--format json|csv]  导出全量审计事件
 *   pnpm audit:prune --before YYYY-MM-DD  清理早于该日的审计事件
 *   pnpm db:backup <target> [--force]    在线热备（VACUUM INTO）到目标文件
 *   pnpm db:restore <source> [--force]   从备份恢复到 --db（先校验完整性）
 *   pnpm security:status                 查看有失败计数/锁定的账号
 *   pnpm tokens:list <username> --storage <dir>  查看某用户名下本地 npm token
 *   pnpm invite:create [--note text] [--expires-in days]  创建一次性邀请码
 *   pnpm invite:list                     列出全部邀请码
 *   pnpm invite:revoke <code>            撤销邀请码
 *   pnpm user:export [--out file]     导出全部账号（含口令哈希，JSON）
 *   pnpm user:import <file|-> [--on-duplicate error|skip|overwrite]
 *
 * 密码策略：add / passwd 读取环境变量 AUTH_SQLITE_PASSWORD_MIN_LENGTH /
 * AUTH_SQLITE_PASSWORD_REQUIRE_MIXED_CASE / AUTH_SQLITE_PASSWORD_REQUIRE_NUMBER，
 * 与 verdaccio.yaml 的 auth.auth-sqlite.password_policy 对齐（避免管理通道绕过策略）。
 *
 * --secret 缺省时读取环境变量 AUTH_SQLITE_PASSWORD_SECRET；两者都没有则按
 * 插件约定明文存储（仅测试环境，会有警告）。
 *
 * 与插件的关系：本工具是管理员通道，不受 auth.allow_registration（锁注册）
 * 开关影响——锁定远程注册后，账号仍由此处创建与维护。
 */
import { existsSync } from 'node:fs';
import { access, copyFile, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import * as crypto from 'node:crypto';
import readline from 'node:readline/promises';
import Database from 'better-sqlite3';

// 直接使用 lib/ 编译产物（由 pnpm install / prepare 或 prepack 生成），
// 不再每次命令都重新构建；产物缺失时给出可操作的提示。
let SqliteStore;
let hashPassword;
let checkPassword;
let createTranslator;
let loadLocaleDir;
let createMessageCatalog;
let DEFAULT_LOCALE_DIR;
let ROLES;
let isAdminRole;
let resolveGrantTarget;
let AUDIT_QUERY_MAX_ROWS;
// 当前进程独立的消息目录实例：与插件一致隔离注册副作用，
// createTranslator / loadLocaleDir 均绑定该实例。
let catalog;
// 当前语言的翻译函数：初始按环境变量解析，main() 中可被 --locale 覆盖。
let t;
// 分两步加载：先只加载自包含的 i18n（失败时没有任何目录可用，只能输出固定提示），
// 再加载其余模块（失败时已有 t，可走 cli.error.lib_load_failed）。
try {
	({ createTranslator, loadLocaleDir, createMessageCatalog, DEFAULT_LOCALE_DIR } =
		await import('../lib/src/i18n/index.js'));
	catalog = createMessageCatalog();
	t = createTranslator(process.env.AUTH_SQLITE_LOCALE, catalog);
} catch (error) {
	process.stderr.write(
		`无法加载 lib/ 编译产物：${error?.message ?? error}\n请先执行 \`pnpm install\`（必要时再 \`pnpm build\`）\n`,
	);
	process.exit(1);
}
try {
	({ SqliteStore } = await import('../lib/src/db/index.js'));
	({ hashPassword, checkPassword } = await import('../lib/src/password.js'));
	({ ROLES, isAdminRole } = await import('../lib/src/roles.js'));
	({ resolveGrantTarget } = await import('../lib/src/grants.js'));
	({ AUDIT_QUERY_MAX_ROWS } = await import('../lib/src/constants.js'));
} catch (error) {
	process.stderr.write(`${t('cli.error.lib_load_failed', { error: error?.message ?? error })}\n`);
	process.exit(1);
}

const DEFAULT_DB = 'file:./data/verdaccio.db';

/** 帮助文本（走 i18n 目录，随 --locale / AUTH_SQLITE_LOCALE 切换） */
function helpText() {
	return t('cli.help');
}

// kebab-case 选项名转 camelCase 键名（--admin-password -> adminPassword）
function toCamel(name) {
	return name.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
}

function parseArgs(argv) {
	const options = { positional: [] };
	for (let i = 0; i < argv.length; i++) {
		const arg = argv[i];
		if (
			[
				'--db',
				'--secret',
				'--password',
				'--as',
				'--admin-password',
				'--role',
				'--owner',
				'--out',
				'--on-duplicate',
				'--purge-tokens',
				'--storage',
				'--format',
				'--before',
				'--note',
				'--expires-in',
				'--locale',
				'--locale-dir',
			].includes(arg)
		) {
			options[toCamel(arg.slice(2))] = argv[++i];
		} else if (arg === '--force') {
			options.force = true;
		} else if (arg === '--help' || arg === '-h') {
			options.help = true;
		} else if (arg.startsWith('--')) {
			const eq = arg.indexOf('=');
			if (eq > 2) {
				options[toCamel(arg.slice(2, eq))] = arg.slice(eq + 1);
			} else {
				throw new Error(t('cli.error.parse_args', { arg }));
			}
		} else {
			options.positional.push(arg);
		}
	}
	return options;
}

/** 交互式读入口令（不回显）；非 TTY 返回 null，调用方改用 --password */
function promptHidden(text) {
	return new Promise((resolve) => {
		if (!process.stdin.isTTY) {
			resolve(null);
			return;
		}
		const stdin = process.stdin;
		stdin.setRawMode(true);
		stdin.resume();
		process.stdout.write(text);
		let value = '';
		const finish = () => {
			stdin.removeListener('data', onData);
			stdin.setRawMode(false);
			stdin.pause();
		};
		const onData = (chunk) => {
			for (const ch of chunk.toString('utf8')) {
				if (ch === '\r' || ch === '\n') {
					finish();
					process.stdout.write('\n');
					resolve(value);
					return;
				}
				if (ch === '\x03') {
					finish();
					process.exit(130);
				}
				if (ch === '\x7f' || ch === '\b') {
					value = value.slice(0, -1);
					process.stdout.write('\b \b');
				} else {
					value += ch;
					process.stdout.write('*');
				}
			}
		};
		stdin.on('data', onData);
	});
}

async function confirm(question) {
	const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
	const answer = await rl.question(question);
	rl.close();
	return /^y(es)?$/i.test(answer.trim());
}

/**
 * 管理员鉴权：--as <admin> 指定身份，校验其口令哈希与 role。
 * 所有命令（含 list/get 等只读命令）都必须先通过此校验。
 */
async function authorizeAdmin(store, options) {
	// 空库引导：没有任何账号时无法校验管理员，放行以便创建首个 admin
	// （仅 add 会真正写入，其余命令在空库下本就没有可操作的数据）。
	if (store.countUsers() === 0) {
		return;
	}
	if (!options.as) {
		throw new Error(t('cli.error.missing_as'));
	}
	const password =
		options.adminPassword ?? (await promptHidden(t('cli.prompt.admin_password', { username: options.as })));
	if (password === null) {
		throw new Error(t('cli.error.admin_password_unreadable'));
	}
	const user = store.findByCredentials(options.as, password, resolveSecret(options));
	if (!user) {
		throw new Error(t('cli.error.admin_auth', { username: options.as }));
	}
	// 禁用优先于角色判定：被禁用的账号不应暴露其角色信息
	if (user.disabled_at) {
		throw new Error(t('cli.error.admin_disabled', { username: options.as }));
	}
	if (!isAdminRole(user.role)) {
		throw new Error(t('cli.error.not_admin', { username: options.as, role: user.role }));
	}
}

/**
 * 判定导入文件里的 password 是否为已哈希形态。
 *
 * 只接受当前格式 `v1$<迭代数>$<盐 hex>$<摘要 hex>` 与历史 128 位 hex（PBKDF2-64B），
 * 其余一律视为明文并拒绝——防止把明文口令写进数据库（verifyPassword 的明文比对分支
 * 只为历史遗留测试库保留，不应成为新数据的来源）。
 */
function isHashedPassword(value) {
	return /^v1\$\d+\$[0-9a-f]+\$[0-9a-f]+$/i.test(value) || /^[0-9a-f]{128}$/i.test(value);
}

/** 解析 pepper（与插件一致：--secret > 环境变量 > 空；为空时仍按随机盐哈希） */
function resolveSecret(options, warn = false) {
	const secret = options.secret ?? process.env.AUTH_SQLITE_PASSWORD_SECRET ?? '';
	if (warn && secret.length === 0) {
		process.stderr.write(`${t('cli.warn.plain_secret')}\n`);
	}
	return secret;
}

/** 解析新口令：--password 优先，否则交互输入两次并确认 */
async function resolvePassword(provided) {
	if (provided !== undefined) {
		return provided;
	}
	const password = await promptHidden(t('cli.prompt.new_password'));
	if (password === null) {
		throw new Error(t('cli.error.password_unreadable'));
	}
	const again = await promptHidden(t('cli.prompt.confirm_password'));
	if (again !== password) {
		throw new Error(t('cli.error.password_mismatch'));
	}
	return password;
}

/**
 * 解析 CLI 侧密码策略（环境变量），与插件 password_policy 对齐：
 * AUTH_SQLITE_PASSWORD_MIN_LENGTH / _REQUIRE_MIXED_CASE / _REQUIRE_NUMBER。
 * 未设置的环境变量不参与校验（不改变既有行为）。
 */
function resolvePasswordPolicy() {
	const policy = {};
	const minLength = Number(process.env.AUTH_SQLITE_PASSWORD_MIN_LENGTH ?? 0);
	if (Number.isInteger(minLength) && minLength > 0) {
		policy.minLength = minLength;
	}
	const flag = (value) => ['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase());
	if (
		process.env.AUTH_SQLITE_PASSWORD_REQUIRE_MIXED_CASE !== undefined &&
		flag(process.env.AUTH_SQLITE_PASSWORD_REQUIRE_MIXED_CASE)
	) {
		policy.requireMixedCase = true;
	}
	if (
		process.env.AUTH_SQLITE_PASSWORD_REQUIRE_NUMBER !== undefined &&
		flag(process.env.AUTH_SQLITE_PASSWORD_REQUIRE_NUMBER)
	) {
		policy.requireNumber = true;
	}
	return policy;
}

/** 校验明文口令是否满足策略，不满足抛错（与插件共用实现与文案目录） */
function assertPasswordPolicy(password, policy) {
	const check = checkPassword(password, policy);
	if (!check.ok) {
		const reasons = check.issues
			.map((issue) =>
				t(`policy.${issue.code}`, issue.code === 'min_length' ? { min: issue.expected ?? 0 } : undefined),
			)
			.join('; ');
		throw new Error(t('cli.error.policy', { reasons }));
	}
}

/** 断言角色合法，非法时抛错 */
function assertRole(role) {
	if (!ROLES.includes(role)) {
		throw new Error(t('cli.error.invalid_role', { role, roles: ROLES.join(' / ') }));
	}
}

/** 异步判断路径是否存在 */
async function pathExists(target) {
	try {
		await access(target);
		return true;
	} catch {
		return false;
	}
}

/** 读取标准输入全部内容（import - 用） */
async function readStdin() {
	const chunks = [];
	for await (const chunk of process.stdin) {
		chunks.push(chunk);
	}
	return Buffer.concat(chunks).toString('utf8');
}

/**
 * 清理某用户名下的本地 npm token 记录（Verdaccio 默认 local-storage-legacy
 * 将 token 持久化在 <storage>/.token-db.json，结构为 { "<user>": [token...] }）。
 *
 * auth 插件的 SQLite 库中不含 token，删除账号后旧 token 仍留在该文件里；
 * 本函数按用户名整条移除并原子写回，使删除账号同时完成 token 失效。
 * @returns { found: boolean; removed: number }
 */
async function purgeUserTokens(storageDir, username) {
	const file = join(resolve(storageDir), '.token-db.json');
	if (!(await pathExists(file))) {
		return { found: false, removed: 0 };
	}
	let db;
	try {
		db = JSON.parse(await readFile(file, 'utf8'));
	} catch {
		throw new Error(t('cli.error.token_db_invalid', { file }));
	}
	if (db === null || typeof db !== 'object' || !Array.isArray(db[username])) {
		return { found: false, removed: 0 };
	}
	const removed = db[username].length;
	delete db[username];
	// 原子写回：临时文件 + rename，避免进程中断留下半个文件
	const tmp = `${file}.tmp-${process.pid}`;
	await writeFile(tmp, JSON.stringify(db, null, 2));
	await rename(tmp, file);
	return { found: true, removed };
}

/**
 * 读取 <storage>/.token-db.json 中某用户的 token 列表（只读，供 tokens:list）。
 * @returns token 对象数组；文件不存在或无该用户返回 null
 */
async function readUserTokens(storageDir, username) {
	const file = join(resolve(storageDir), '.token-db.json');
	if (!(await pathExists(file))) {
		return null;
	}
	let db;
	try {
		db = JSON.parse(await readFile(file, 'utf8'));
	} catch {
		throw new Error(t('cli.error.token_db_invalid_read', { file }));
	}
	if (db === null || typeof db !== 'object' || !Array.isArray(db[username])) {
		return null;
	}
	return db[username];
}

/** CSV 字段转义（含逗号/引号/换行时加引号并双写内部引号） */
function csvCell(value) {
	const text = value === null || value === undefined ? '' : String(value);
	if (/[",\r\n]/.test(text)) {
		return `"${text.replace(/"/g, '""')}"`;
	}
	return text;
}

/** 生成一次性邀请码（URL 安全、12 字符） */
function generateInviteCode() {
	return crypto.randomBytes(9).toString('base64url');
}

/** 解析 group:add 的拥有者：--owner 优先，否则为 --as 的管理员 */
function resolveGroupOwner(store, options) {
	const ownerName = options.owner ?? options.as;
	if (!ownerName) {
		throw new Error(t('cli.error.group_owner_required'));
	}
	const owner = store.findByUsername(ownerName);
	if (!owner) {
		throw new Error(t('cli.error.owner_missing', { name: ownerName }));
	}
	return owner;
}

const commands = {
	async add(options, args, store) {
		const username = args[0];
		if (!username) throw new Error(t('cli.error.missing_username'));
		assertRole(options.role ?? 'user');
		if (store.findByUsername(username)) {
			throw new Error(t('cli.error.user_exists', { name: username }));
		}
		const secret = resolveSecret(options, true);
		const password = await resolvePassword(options.password);
		assertPasswordPolicy(password, resolvePasswordPolicy());

		const isEmpty = store.countUsers() === 0;
		const role = isEmpty ? 'admin' : (options.role ?? 'user');
		if (isEmpty) {
			process.stdout.write(`${t('cli.info.bootstrap')}\n`);
		}
		store.createUser({ username, password: hashPassword(password, secret), role });
		process.stdout.write(`${t('cli.info.user_created', { name: username, role })}\n`);
	},

	async list(options, args, store) {
		const rows = store.listUsers();
		if (rows.length === 0) {
			process.stdout.write(`${t('cli.empty.users')}\n`);
			return;
		}
		process.stdout.write(['id', 'username', 'role', 'created_at', 'disabled_at'].join('\t') + '\n');
		for (const row of rows) {
			process.stdout.write(
				`${row.id}\t${row.username}\t${row.role}\t${row.created_at}\t${row.disabled_at ?? ''}\n`,
			);
		}
	},

	async get(options, args, store) {
		const username = args[0];
		if (!username) throw new Error(t('cli.error.missing_username'));
		const user = store.findByUsername(username);
		if (!user) {
			throw new Error(t('cli.error.user_missing', { name: username }));
		}
		const groups = store.groupsOf(user.id);
		process.stdout.write(
			[
				`id:        ${user.id}`,
				`username:  ${user.username}`,
				`role:      ${user.role}`,
				`created:   ${user.created_at}`,
				`updated:   ${user.updated_at}`,
				`disabled:  ${user.disabled_at ?? t('cli.get.none')}`,
				`groups:    ${groups.length > 0 ? groups.join(', ') : t('cli.get.none')}`,
			].join('\n') + '\n',
		);
	},

	async passwd(options, args, store) {
		const username = args[0];
		if (!username) throw new Error(t('cli.error.missing_username'));
		const secret = resolveSecret(options, true);
		const password = await resolvePassword(options.password);
		assertPasswordPolicy(password, resolvePasswordPolicy());
		const user = store.findByUsername(username);
		if (!user) {
			throw new Error(t('cli.error.user_missing', { name: username }));
		}
		store.updatePassword(user.id, hashPassword(password, secret));
		process.stdout.write(`${t('cli.info.password_reset', { name: username })}\n`);
	},

	async 'set-role'(options, args, store) {
		const [username, role] = args;
		if (!username || !role) throw new Error(t('cli.error.usage_set_role'));
		assertRole(role);
		const target = store.findByUsername(username);
		if (!target) {
			throw new Error(t('cli.error.user_missing', { name: username }));
		}
		if (role !== 'admin' && store.isLastEnabledAdmin(target)) {
			throw new Error(t('cli.error.last_admin_downgrade', { name: username }));
		}
		store.updateRole(target.id, role);
		process.stdout.write(`${t('cli.info.role_updated', { name: username, role })}\n`);
	},

	async 'user:disable'(options, args, store) {
		const username = args[0];
		if (!username) throw new Error(t('cli.error.missing_username'));
		const target = store.findByUsername(username);
		if (!target) {
			throw new Error(t('cli.error.user_missing', { name: username }));
		}
		// 与 set-role / remove 同族保护：不允许禁用「唯一处于启用状态」的管理员
		if (store.isLastEnabledAdmin(target)) {
			throw new Error(t('cli.error.last_admin_disable', { name: username }));
		}
		store.setDisabled(target.id, new Date().toISOString());
		process.stdout.write(`${t('cli.info.user_disabled', { name: username })}\n`);
	},

	async 'user:enable'(options, args, store) {
		const username = args[0];
		if (!username) throw new Error(t('cli.error.missing_username'));
		const target = store.findByUsername(username);
		if (!target) {
			throw new Error(t('cli.error.user_missing', { name: username }));
		}
		store.setDisabled(target.id, null);
		process.stdout.write(`${t('cli.info.user_enabled', { name: username })}\n`);
	},

	async remove(options, args, store) {
		const username = args[0];
		if (!username) throw new Error(t('cli.error.missing_username'));
		const user = store.findByUsername(username);
		if (!user) {
			throw new Error(t('cli.error.user_missing', { name: username }));
		}
		if (store.isLastEnabledAdmin(user)) {
			throw new Error(t('cli.error.last_admin_delete', { name: username }));
		}
		const ownedGroups = store.ownedGroupCount(user.id);
		if (ownedGroups > 0) {
			throw new Error(t('cli.error.owns_groups', { name: username, count: ownedGroups }));
		}
		if (!options.force) {
			const ok = await confirm(t('cli.confirm.remove_user', { name: username }));
			if (!ok) {
				process.stdout.write(`${t('cli.info.cancelled')}\n`);
				return;
			}
		}
		store.deleteUserCascade(user.id);
		if (options.purgeTokens) {
			const result = await purgeUserTokens(options.purgeTokens, username);
			if (result.found) {
				process.stdout.write(`${t('cli.info.tokens_purged', { name: username, count: result.removed })}\n`);
			} else {
				process.stdout.write(`${t('cli.info.tokens_absent', { name: username })}\n`);
			}
		}
		process.stdout.write(`${t('cli.info.user_removed', { name: username })}\n`);
	},

	async 'group:add'(options, args, store) {
		const name = args[0];
		if (!name) throw new Error(t('cli.error.missing_group'));
		if (store.findGroupByName(name)) {
			throw new Error(t('cli.error.group_exists', { name }));
		}
		const owner = resolveGroupOwner(store, options);
		store.createGroup(name, owner.id);
		process.stdout.write(`${t('cli.info.group_created', { name, owner: owner.username })}\n`);
	},

	async 'group:rename'(options, args, store) {
		const [oldName, newName] = args;
		if (!oldName || !newName) throw new Error(t('cli.error.usage_group_rename'));
		const group = store.findGroupByName(oldName);
		if (!group) throw new Error(t('cli.error.group_missing', { name: oldName }));
		if (oldName !== newName && store.findGroupByName(newName)) {
			throw new Error(t('cli.error.group_name_taken', { name: newName }));
		}
		store.renameGroup(group.id, newName);
		process.stdout.write(`${t('cli.info.group_renamed', { old: oldName, new: newName })}\n`);
	},

	async 'group:remove'(options, args, store) {
		const name = args[0];
		if (!name) throw new Error(t('cli.error.missing_group'));
		const group = store.findGroupByName(name);
		if (!group) throw new Error(t('cli.error.group_missing', { name }));
		if (!options.force) {
			const ok = await confirm(t('cli.confirm.remove_group', { name }));
			if (!ok) {
				process.stdout.write(`${t('cli.info.cancelled')}\n`);
				return;
			}
		}
		store.deleteGroupCascade(group.id);
		process.stdout.write(`${t('cli.info.group_removed', { name })}\n`);
	},

	async 'group:list'(options, args, store) {
		const groups = store.listGroups();
		if (groups.length === 0) {
			process.stdout.write(`${t('cli.empty.groups')}\n`);
			return;
		}
		const nameOf = new Map(store.listUsers().map((row) => [row.id, row.username]));
		process.stdout.write(['id', 'name', 'owner', 'members'].join('\t') + '\n');
		for (const group of groups) {
			process.stdout.write(
				`${group.id}\t${group.name}\t${nameOf.get(group.owner_id) ?? group.owner_id}\t${store.groupMembers(group.id).length}\n`,
			);
		}
	},

	async 'group:members'(options, args, store) {
		const name = args[0];
		if (!name) throw new Error(t('cli.error.missing_group'));
		const group = store.findGroupByName(name);
		if (!group) throw new Error(t('cli.error.group_missing', { name }));
		const members = store.groupMembers(group.id);
		process.stdout.write(members.length > 0 ? `${members.join('\n')}\n` : `${t('cli.empty.members')}\n`);
	},

	async 'group:add-member'(options, args, store) {
		const [groupName, username] = args;
		if (!groupName || !username) throw new Error(t('cli.error.usage_group_member_add'));
		const group = store.findGroupByName(groupName);
		if (!group) throw new Error(t('cli.error.group_missing', { name: groupName }));
		const user = store.findByUsername(username);
		if (!user) throw new Error(t('cli.error.user_missing', { name: username }));
		store.addGroupMember(group.id, user.id);
		process.stdout.write(`${t('cli.info.member_added', { user: username, group: groupName })}\n`);
	},

	async 'group:remove-member'(options, args, store) {
		const [groupName, username] = args;
		if (!groupName || !username) throw new Error(t('cli.error.usage_group_member_remove'));
		const group = store.findGroupByName(groupName);
		if (!group) throw new Error(t('cli.error.group_missing', { name: groupName }));
		const user = store.findByUsername(username);
		if (!user) throw new Error(t('cli.error.user_missing', { name: username }));
		store.removeGroupMember(group.id, user.id);
		process.stdout.write(`${t('cli.info.member_removed', { user: username, group: groupName })}\n`);
	},

	async grant(options, args, store) {
		const [pkgName, targetSpec] = args;
		if (!pkgName || !targetSpec) throw new Error(t('cli.error.usage_grant'));
		// 先校验授权目标再登记包：无效目标不应在库里留下空包行
		const resolved = resolveGrantTarget(store, t, targetSpec);
		if ('status' in resolved) throw new Error(resolved.message);
		const pkgId = store.registerPackage(pkgName);
		if ('userId' in resolved) {
			store.grantPackageToUser(pkgId, resolved.userId);
		} else {
			store.grantPackageToGroup(pkgId, resolved.groupId);
		}
		const kind = 'userId' in resolved ? 'user' : 'group';
		const name = targetSpec.slice(targetSpec.indexOf(':') + 1);
		process.stdout.write(`${t('cli.info.granted', { pkg: pkgName, kind, name })}\n`);
	},

	async revoke(options, args, store) {
		const [pkgName, targetSpec] = args;
		if (!pkgName || !targetSpec) throw new Error(t('cli.error.usage_revoke'));
		const resolved = resolveGrantTarget(store, t, targetSpec);
		if ('status' in resolved) throw new Error(resolved.message);
		const pkg = store.findPackageByName(pkgName);
		if (!pkg) throw new Error(t('cli.error.pkg_not_registered', { name: pkgName }));
		if ('userId' in resolved) {
			store.revokePackageFromUser(pkg.id, resolved.userId);
		} else {
			store.revokePackageFromGroup(pkg.id, resolved.groupId);
		}
		const kind = 'userId' in resolved ? 'user' : 'group';
		const name = targetSpec.slice(targetSpec.indexOf(':') + 1);
		process.stdout.write(`${t('cli.info.revoked', { pkg: pkgName, kind, name })}\n`);
	},

	async export(options, args, store) {
		const rows = store
			.listUserRecords()
			.map((row) => ({ username: row.username, password: row.password, role: row.role }));
		const json = `${JSON.stringify(rows, null, 2)}\n`;
		if (options.out) {
			await writeFile(resolve(options.out), json);
			process.stderr.write(`${t('cli.info.exported', { count: rows.length, path: options.out })}\n`);
			return;
		}
		process.stdout.write(json);
	},

	async import(options, args, store) {
		const source = args[0];
		if (!source) throw new Error(t('cli.error.usage_import'));
		let text;
		try {
			text = source === '-' ? await readStdin() : await readFile(source, 'utf8');
		} catch {
			throw new Error(t('cli.error.file_read', { path: source }));
		}
		let data;
		try {
			data = JSON.parse(text);
		} catch {
			throw new Error(t('cli.error.json_invalid'));
		}
		if (!Array.isArray(data)) {
			throw new Error(t('cli.error.import_shape'));
		}
		const mode = options.onDuplicate ?? 'error';
		if (!['error', 'skip', 'overwrite'].includes(mode)) {
			throw new Error(t('cli.error.on_duplicate', { mode }));
		}
		// 阶段一：全量预校验并生成执行计划（此阶段无任何写库动作）。
		// 「已存在」= 库里已有或本批前序记录将创建；文件内重名因此与逐条顺序执行同口径。
		const plan = [];
		const plannedNames = new Set();
		for (const item of data) {
			if (!item || typeof item.username !== 'string' || typeof item.password !== 'string') {
				throw new Error(t('cli.error.record_shape'));
			}
			if (!isHashedPassword(item.password)) {
				throw new Error(t('cli.error.import_plaintext', { name: item.username }));
			}
			const role = item.role ?? 'user';
			assertRole(role);
			const exists = Boolean(store.findByUsername(item.username)) || plannedNames.has(item.username);
			if (!exists) {
				plan.push({ action: 'create', username: item.username, password: item.password, role });
			} else if (mode === 'skip') {
				plan.push({ action: 'skip', username: item.username });
			} else if (mode === 'overwrite') {
				plan.push({ action: 'update', username: item.username, password: item.password, role });
			} else {
				throw new Error(t('cli.error.import_exists', { name: item.username }));
			}
			plannedNames.add(item.username);
		}
		// 阶段二：整批在一个写事务内落地，任何一条失败即整体回滚（不留半批状态）
		const counts = { created: 0, updated: 0, skipped: 0 };
		store.withTransaction(() => {
			for (const step of plan) {
				if (step.action === 'skip') {
					counts.skipped++;
					continue;
				}
				if (step.action === 'create') {
					store.createUser({ username: step.username, password: step.password, role: step.role });
					counts.created++;
					continue;
				}
				const existing = store.findByUsername(step.username);
				if (!existing) {
					throw new Error(t('cli.error.import_exists', { name: step.username }));
				}
				store.updatePassword(existing.id, step.password);
				if (existing.role !== step.role) {
					store.updateRole(existing.id, step.role);
				}
				counts.updated++;
			}
		});
		process.stdout.write(
			`${t('cli.info.import_done', { created: counts.created, updated: counts.updated, skipped: counts.skipped })}\n`,
		);
	},

	async 'audit:list'(options, args, store) {
		let limit = args[0] === undefined ? 50 : Number(args[0]);
		if (!Number.isInteger(limit) || limit <= 0) throw new Error(t('cli.error.limit_positive'));
		if (limit > AUDIT_QUERY_MAX_ROWS) {
			process.stderr.write(
				`${t('cli.warn.audit_limit_clamped', { requested: limit, max: AUDIT_QUERY_MAX_ROWS })}\n`,
			);
			limit = AUDIT_QUERY_MAX_ROWS;
		}
		const rows = store.listAuditEvents(limit);
		if (rows.length === 0) {
			process.stdout.write(`${t('cli.empty.audit')}\n`);
			return;
		}
		process.stdout.write(['id', 'event', 'username', 'package', 'detail', 'created_at'].join('\t') + '\n');
		for (const row of rows) {
			process.stdout.write(
				`${row.id}\t${row.event}\t${row.username ?? ''}\t${row.package ?? ''}\t${row.detail ?? ''}\t${row.created_at}\n`,
			);
		}
	},

	async 'db:backup'(options, args, store) {
		const target = args[0];
		if (!target) throw new Error(t('cli.error.usage_db_backup'));
		const targetPath = resolve(target);
		if ((await pathExists(targetPath)) && !options.force) {
			throw new Error(t('cli.error.backup_exists', { path: targetPath }));
		}
		// 先写同目录临时文件再原子改名：--force 覆盖时不会先把旧备份删除，
		// 失败也会留下旧文件（VACUUM INTO 不允许目标已存在）
		const tmpPath = `${targetPath}.tmp-${process.pid}-${Date.now()}`;
		try {
			store.backupTo(tmpPath);
			await rm(targetPath, { force: true });
			await rename(tmpPath, targetPath);
		} catch (error) {
			await rm(tmpPath, { force: true });
			throw error;
		}
		process.stdout.write(`${t('cli.info.backup_done', { path: targetPath })}\n`);
	},

	async 'db:restore'(options, args) {
		const source = args[0];
		if (!source) throw new Error(t('cli.error.usage_db_restore'));
		const sourcePath = resolve(source);
		if (!(await pathExists(sourcePath))) {
			throw new Error(t('cli.error.restore_source_missing', { path: sourcePath }));
		}
		const targetPath = resolve((options.db ?? DEFAULT_DB).replace(/^file:/, ''));
		if (targetPath === sourcePath) {
			throw new Error(t('cli.error.restore_same_path'));
		}
		// 先校验备份本身可用：只读连接跑 integrity_check，任何非 ok（含无法解析）都拒绝恢复
		const probe = new Database(sourcePath, { readonly: true, fileMustExist: true });
		let integrity;
		try {
			integrity = probe.pragma('integrity_check', { simple: true });
		} catch (error) {
			integrity = `ERROR: ${error?.message ?? error}`;
		} finally {
			probe.close();
		}
		if (integrity !== 'ok') {
			throw new Error(t('cli.error.restore_integrity', { result: String(integrity) }));
		}
		// 目标仍有 WAL/SHM 说明服务未正常停止：此时换主库会丢/混数据，一律拒绝
		const presentSidecars = [];
		for (const file of [`${targetPath}-wal`, `${targetPath}-shm`]) {
			if (await pathExists(file)) presentSidecars.push(file);
		}
		if (presentSidecars.length > 0) {
			throw new Error(t('cli.error.restore_active_wal', { files: presentSidecars.join(', ') }));
		}
		const targetExists = await pathExists(targetPath);
		if (targetExists && !options.force) {
			throw new Error(t('cli.error.restore_target_exists', { path: targetPath }));
		}
		// 同目录临时文件 + 原子改名：中途失败不会破坏现有目标库
		await mkdir(dirname(targetPath), { recursive: true });
		const tmpPath = `${targetPath}.restore-tmp-${process.pid}-${Date.now()}`;
		try {
			await copyFile(sourcePath, tmpPath);
			if (targetExists) {
				await rm(targetPath);
			}
			await rename(tmpPath, targetPath);
		} catch (error) {
			await rm(tmpPath, { force: true });
			throw error;
		}
		process.stdout.write(`${t('cli.info.restore_done', { source: sourcePath, target: targetPath })}\n`);
	},

	async 'audit:export'(options, args, store) {
		const format = options.format ?? 'json';
		if (!['json', 'csv'].includes(format)) {
			throw new Error(t('cli.error.format_invalid', { format }));
		}
		// SQL 层只取「最近 N 条」并翻转为升序，不再全表加载后切片（与管理 API 导出同一上限）
		const rows = store.listRecentAuditEvents(AUDIT_QUERY_MAX_ROWS);
		let text;
		if (format === 'csv') {
			const header = ['id', 'event', 'username', 'package', 'detail', 'created_at'];
			const lines = [header.map(csvCell).join(',')];
			for (const row of rows) {
				lines.push(
					[row.id, row.event, row.username, row.package, row.detail, row.created_at].map(csvCell).join(','),
				);
			}
			text = `${lines.join('\n')}\n`;
		} else {
			text = `${JSON.stringify(rows, null, 2)}\n`;
		}
		if (options.out) {
			await writeFile(resolve(options.out), text);
			process.stderr.write(
				`${t('cli.info.audit_exported', { count: rows.length, path: options.out, format })}\n`,
			);
			return;
		}
		process.stdout.write(text);
	},

	async 'audit:prune'(options, args, store) {
		const before = options.before;
		if (!before || !/^\d{4}-\d{2}-\d{2}$/.test(before)) {
			throw new Error(t('cli.error.usage_audit_prune'));
		}
		const deleted = store.deleteAuditEventsBefore(before);
		process.stdout.write(`${t('cli.info.audit_pruned', { count: deleted, before })}\n`);
	},

	async 'security:status'(options, args, store) {
		const rows = store.lockedAccounts();
		if (rows.length === 0) {
			process.stdout.write(`${t('cli.empty.security')}\n`);
			return;
		}
		process.stdout.write(['username', 'fails', 'locked_until', 'remaining_min'].join('\t') + '\n');
		const now = Date.now();
		for (const row of rows) {
			const remaining =
				row.locked_until === null ? '' : String(Math.max(0, Math.ceil((row.locked_until - now) / 60_000)));
			process.stdout.write(
				`${row.username}\t${row.fails}\t${row.locked_until === null ? '-' : new Date(row.locked_until).toISOString()}\t${remaining}\n`,
			);
		}
	},

	async 'tokens:list'(options, args, store) {
		const username = args[0];
		if (!username) throw new Error(t('cli.error.usage_tokens'));
		if (!options.storage) throw new Error(t('cli.error.storage_missing'));
		if (!store.findByUsername(username)) {
			throw new Error(t('cli.error.user_missing', { name: username }));
		}
		const tokens = await readUserTokens(options.storage, username);
		if (tokens === null) {
			process.stdout.write(`${t('cli.info.tokens_absent', { name: username })}\n`);
			return;
		}
		if (tokens.length === 0) {
			process.stdout.write(`${t('cli.info.tokens_empty', { name: username })}\n`);
			return;
		}
		process.stdout.write(`${t('cli.info.tokens_header', { name: username, count: tokens.length })}\n`);
		tokens.forEach((token, index) => {
			process.stdout.write(`[${index}] ${JSON.stringify(token)}\n`);
		});
	},

	async 'invite:create'(options, args, store) {
		if (!options.as) throw new Error(t('cli.error.invite_as_missing'));
		const creator = store.findByUsername(options.as);
		if (!creator) throw new Error(t('cli.error.user_missing', { name: options.as }));
		let expiresAt;
		if (options.expiresIn !== undefined) {
			const days = Number(options.expiresIn);
			if (!Number.isFinite(days) || days <= 0) throw new Error(t('cli.error.expires_invalid'));
			expiresAt = new Date(Date.now() + days * 86_400_000);
		}
		const invite = store.createInvite(generateInviteCode(), creator.id, {
			note: options.note,
			expiresAt,
		});
		process.stdout.write(`${t('cli.info.invite_created', { code: invite.code })}\n`);
		if (expiresAt) {
			process.stdout.write(`${t('cli.info.invite_valid_until', { until: expiresAt.toISOString() })}\n`);
		}
		process.stdout.write(`${t('cli.info.invite_usage')}\n`);
	},

	async 'invite:list'(options, args, store) {
		const rows = store.listInvites();
		if (rows.length === 0) {
			process.stdout.write(`${t('cli.empty.invites')}\n`);
			return;
		}
		process.stdout.write(['code', 'note', 'used_at', 'expires_at', 'created_at'].join('\t') + '\n');
		for (const row of rows) {
			process.stdout.write(
				`${row.code}\t${row.note ?? ''}\t${row.used_at ?? '-'}\t${row.expires_at ?? '-'}\t${row.created_at}\n`,
			);
		}
	},

	async 'invite:revoke'(options, args, store) {
		const code = args[0];
		if (!code) throw new Error(t('cli.error.invite_code_missing'));
		if (!store.revokeInvite(code)) {
			throw new Error(t('cli.error.invite_not_found', { code }));
		}
		process.stdout.write(`${t('cli.info.invite_revoked', { code })}\n`);
	},

	async 'pkg:list'(options, args, store) {
		const rows = store.listPackageGrants(args[0]);
		if (rows.length === 0) {
			process.stdout.write(`${args[0] ? t('cli.empty.pkg_named', { name: args[0] }) : t('cli.empty.pkg')}\n`);
			return;
		}
		process.stdout.write(['package', 'user', 'group'].join('\t') + '\n');
		for (const row of rows) {
			process.stdout.write(`${row.package}\t${row.username ?? ''}\t${row.group ?? ''}\n`);
		}
	},
};

async function main() {
	const options = parseArgs(process.argv.slice(2));
	// 语言目录：--locale-dir / AUTH_SQLITE_LOCALE_DIR 显式指定时必须可加载；
	// 未指定时按约定目录 <进程 cwd>/locales「存在才加载」，与插件 config.ts 同口径
	// （存在但内容非法同样报错退出，不静默降级）。
	const localeDir = options.localeDir ?? process.env.AUTH_SQLITE_LOCALE_DIR;
	const defaultLocaleDir = resolve(process.cwd(), DEFAULT_LOCALE_DIR);
	const dirToLoad = localeDir ?? (existsSync(defaultLocaleDir) ? defaultLocaleDir : undefined);
	if (dirToLoad) {
		try {
			loadLocaleDir(dirToLoad, catalog);
		} catch (error) {
			process.stderr.write(`${t('error.locale_dir_invalid', { dir: dirToLoad, cause: error.message })}\n`);
			process.exitCode = 1;
			return;
		}
	}
	// 语言优先级：--locale > AUTH_SQLITE_LOCALE > 默认（zh-CN）
	t = createTranslator(options.locale ?? process.env.AUTH_SQLITE_LOCALE, catalog);
	if (options.password !== undefined || options.adminPassword !== undefined) {
		process.stderr.write(`${t('cli.warn.argv_password')}\n`);
	}
	if (options.help || options.positional.length === 0) {
		process.stdout.write(helpText());
		return;
	}
	const [command, ...args] = options.positional;
	const handler = commands[command];
	if (!handler) {
		process.stderr.write(`${t('cli.error.unknown_command', { command })}\n\n${helpText()}`);
		process.exitCode = 1;
		return;
	}
	const dbUrl = options.db ?? DEFAULT_DB;
	// db:restore 会整体替换目标库：先用一次性连接完成管理员鉴权并立即关闭
	// （关闭时 SQLite 回收 -wal/-shm），避免恢复过程中本进程仍持有目标库文件。
	// 目标尚不存在时没有可校验的账号库，跳过鉴权（恢复等于首次落库）。
	if (command === 'db:restore') {
		const rawTarget = resolve(dbUrl.replace(/^file:/, ''));
		let authStore;
		let authorized = true;
		try {
			if (await pathExists(rawTarget)) {
				authStore = new SqliteStore(dbUrl);
				await authorizeAdmin(authStore, options);
			}
		} catch (error) {
			process.stderr.write(`${error?.message ?? error}\n`);
			process.exitCode = 1;
			authorized = false;
		} finally {
			authStore?.close();
		}
		if (!authorized) {
			return;
		}
		// 鉴权连接已关闭（SQLite 回收 -wal/-shm），此时执行替换才安全
		try {
			await handler(options, args, undefined);
		} catch (error) {
			process.stderr.write(`${error?.message ?? error}\n`);
			process.exitCode = 1;
		}
		return;
	}
	const store = new SqliteStore(dbUrl);
	try {
		await authorizeAdmin(store, options);
		await handler(options, args, store);
	} catch (error) {
		process.stderr.write(`${error?.message ?? error}\n`);
		process.exitCode = 1;
	} finally {
		store.close();
	}
}

main();
