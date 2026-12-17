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
 *   pnpm user:remove <username> [--db ...] [--force]
 *
 * --secret 缺省时读取环境变量 AUTH_SQLITE_PASSWORD_SECRET；两者都没有则按
 * 插件约定明文存储（仅测试环境，会有警告）。
 *
 * 与插件的关系：本工具是管理员通道，不受 auth.allow_registration（锁注册）
 * 开关影响——锁定远程注册后，账号仍由此处创建与维护。
 */
import readline from 'node:readline/promises';

// 直接使用 lib/ 编译产物（由 pnpm install / prepare 或 prepack 生成），
// 不再每次命令都重新构建；产物缺失时给出可操作的提示。
let SqliteStore;
let hashPassword;
let ROLES;
let isAdminRole;
try {
	({ SqliteStore } = await import('../lib/src/db.js'));
	({ hashPassword } = await import('../lib/src/password.js'));
	({ ROLES, isAdminRole } = await import('../lib/src/roles.js'));
} catch {
	process.stderr.write('无法加载 lib/ 编译产物：请先执行 `pnpm install`（必要时再 `pnpm build`）\n');
	process.exit(1);
}

const DEFAULT_DB = 'file:./data/verdaccio.db';

const HELP = `用法: user:<command> [选项]

命令:
  add <username>            创建用户（口令交互输入，或用 --password）
  list                      列出全部用户
  get <username>            查看用户详情与所属分组
  passwd <username>         重置用户口令（无需旧口令）
  set-role <user> <role>   授予/撤销管理员（admin | user）
  remove <username>         删除用户（交互确认，或用 --force）

公共选项:
  --db <url>                SQLite 位置（默认 file:./data/verdaccio.db）
  --as <admin>              以该管理员身份执行（校验其口令与角色，必填）
  --admin-password <pw>     非交互模式指定管理员口令（会留在 shell 历史，慎用）
  --secret <salt>           PBKDF2 盐值（默认取环境变量 AUTH_SQLITE_PASSWORD_SECRET）
  --password <pw>           非交互模式指定新口令（会留在 shell 历史，慎用）
  --role <admin|user>       add 时指定角色；缺省：首个用户 admin，其余 user
  --force                   删除时跳过确认
  -h, --help                显示帮助

示例:
  pnpm user:add alice                       # 空库首用户自动成为 admin
  pnpm user:list --as alice                 # 校验 alice 的管理员口令后列出
  pnpm user:set-role bob admin --as alice
  pnpm user:remove bob --force --as alice
`;

// kebab-case 选项名转 camelCase 键名（--admin-password -> adminPassword）
function toCamel(name) {
	return name.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
}

function parseArgs(argv) {
	const options = { positional: [] };
	for (let i = 0; i < argv.length; i++) {
		const arg = argv[i];
		if (['--db', '--secret', '--password', '--as', '--admin-password', '--role'].includes(arg)) {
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
				throw new Error(`无法解析参数: ${arg}`);
			}
		} else {
			options.positional.push(arg);
		}
	}
	return options;
}

/** 交互式读入口令（不回显）；非 TTY 返回 null，调用方改用 --password */
function promptHidden(text) {
	return new Promise(resolve => {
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
		const onData = chunk => {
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
		throw new Error('缺少 --as <admin>：用户管理需以管理员身份执行');
	}
	const password = options.adminPassword ?? (await promptHidden(`请输入 ${options.as} 的管理员口令: `));
	if (password === null) {
		throw new Error('无法读取管理员口令：请在交互式终端运行，或使用 --admin-password 指定');
	}
	const user = store.findByCredentials(options.as, hashPassword(password, resolveSecret(options)));
	if (!user) {
		throw new Error(`管理员 ${options.as} 的口令错误或账号不存在`);
	}
	if (!isAdminRole(user.role)) {
		throw new Error(`用户 ${options.as} 不是管理员（role=${user.role}）`);
	}
}

/** 解析盐值（与插件一致：--secret > 环境变量 > 空） */
function resolveSecret(options, warn = false) {
	const secret = options.secret ?? process.env.AUTH_SQLITE_PASSWORD_SECRET ?? '';
	if (warn && secret.length === 0) {
		process.stderr.write('[warn] 未提供 --secret / AUTH_SQLITE_PASSWORD_SECRET，将明文存储口令（仅限测试环境）\n');
	}
	return secret;
}

/** 解析新口令：--password 优先，否则交互输入两次并确认 */
async function resolvePassword(provided) {
	if (provided !== undefined) {
		return provided;
	}
	const password = await promptHidden('请输入新口令: ');
	if (password === null) {
		throw new Error('无法读取口令：请在交互式终端中运行，或使用 --password 指定');
	}
	const again = await promptHidden('请再次输入新口令: ');
	if (again !== password) {
		throw new Error('两次输入的口令不一致');
	}
	return password;
}

/** 断言角色合法，非法时抛错 */
function assertRole(role) {
	if (!ROLES.includes(role)) {
		throw new Error(`非法角色 "${role}"（应为 ${ROLES.join(' / ')}）`);
	}
}

const commands = {
	async add(options, args, store) {
		const username = args[0];
		if (!username) throw new Error('缺少用户名');
		assertRole(options.role ?? 'user');
		if (store.findByUsername(username)) {
			throw new Error(`用户 ${username} 已存在`);
		}
		const secret = resolveSecret(options, true);
		const password = await resolvePassword(options.password);

		const isEmpty = store.countUsers() === 0;
		const role = isEmpty ? 'admin' : options.role ?? 'user';
		if (isEmpty) {
			process.stdout.write('[info] 数据库为空，首个用户自动设为 admin\n');
		}
		store.createUser({ username, password: hashPassword(password, secret), role });
		process.stdout.write(`用户 ${username} 创建成功（role=${role}）\n`);
	},

	async list(options, args, store) {
		const rows = store.listUsers();
		if (rows.length === 0) {
			process.stdout.write('（暂无用户）\n');
			return;
		}
		process.stdout.write(['id', 'username', 'role', 'email', 'created_at'].join('\t') + '\n');
		for (const row of rows) {
			process.stdout.write(`${row.id}\t${row.username}\t${row.role}\t${row.email ?? ''}\t${row.created_at}\n`);
		}
	},

	async get(options, args, store) {
		const username = args[0];
		if (!username) throw new Error('缺少用户名');
		const user = store.findByUsername(username);
		if (!user) {
			throw new Error(`用户 ${username} 不存在`);
		}
		const groups = store.groupsOf(user.id);
		process.stdout.write(
			[
				`id:        ${user.id}`,
				`username:  ${user.username}`,
				`role:      ${user.role}`,
				`email:     ${user.email ?? ''}`,
				`created:   ${user.created_at}`,
				`updated:   ${user.updated_at}`,
				`groups:    ${groups.length > 0 ? groups.join(', ') : '（无）'}`,
			].join('\n') + '\n',
		);
	},

	async passwd(options, args, store) {
		const username = args[0];
		if (!username) throw new Error('缺少用户名');
		const secret = resolveSecret(options, true);
		const password = await resolvePassword(options.password);
		const user = store.findByUsername(username);
		if (!user) {
			throw new Error(`用户 ${username} 不存在`);
		}
		store.updatePassword(user.id, hashPassword(password, secret));
		process.stdout.write(`用户 ${username} 的口令已重置\n`);
	},

	async 'set-role'(options, args, store) {
		const [username, role] = args;
		if (!username || !role) throw new Error('用法: user:set-role <username> <admin|user>');
		assertRole(role);
		const target = store.findByUsername(username);
		if (!target) {
			throw new Error(`用户 ${username} 不存在`);
		}
		if (isAdminRole(target.role) && role !== 'admin' && store.countAdmins() <= 1) {
			throw new Error(`拒绝降级：${username} 是当前唯一的管理员`);
		}
		store.updateRole(target.id, role);
		process.stdout.write(`用户 ${username} 的角色已更新为 ${role}\n`);
	},

	async remove(options, args, store) {
		const username = args[0];
		if (!username) throw new Error('缺少用户名');
		const user = store.findByUsername(username);
		if (!user) {
			throw new Error(`用户 ${username} 不存在`);
		}
		if (isAdminRole(user.role) && store.countAdmins() <= 1) {
			throw new Error(`拒绝删除：${username} 是当前唯一的管理员`);
		}
		const ownedGroups = store.ownedGroupCount(user.id);
		if (ownedGroups > 0) {
			throw new Error(`用户 ${username} 仍是 ${ownedGroups} 个分组的拥有者，请先移交或删除这些分组`);
		}
		if (!options.force) {
			const ok = await confirm(`确认删除用户 ${username} 及其授权记录？(y/N) `);
			if (!ok) {
				process.stdout.write('已取消\n');
				return;
			}
		}
		store.deleteUserCascade(user.id);
		process.stdout.write(`用户 ${username} 已删除\n`);
	},
};

async function main() {
	const options = parseArgs(process.argv.slice(2));
	if (options.help || options.positional.length === 0) {
		process.stdout.write(HELP);
		return;
	}
	const [command, ...args] = options.positional;
	const handler = commands[command];
	if (!handler) {
		process.stderr.write(`未知命令: ${command}\n\n${HELP}`);
		process.exitCode = 1;
		return;
	}
	const store = new SqliteStore(options.db ?? DEFAULT_DB);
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
