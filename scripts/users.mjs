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
 *   pnpm user:export [--out file]     导出全部账号（含口令哈希，JSON）
 *   pnpm user:import <file|-> [--on-duplicate error|skip|overwrite]
 *
 * --secret 缺省时读取环境变量 AUTH_SQLITE_PASSWORD_SECRET；两者都没有则按
 * 插件约定明文存储（仅测试环境，会有警告）。
 *
 * 与插件的关系：本工具是管理员通道，不受 auth.allow_registration（锁注册）
 * 开关影响——锁定远程注册后，账号仍由此处创建与维护。
 */
import { access, readFile, rename, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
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
  remove <username>         删除用户（交互确认，或用 --force；--purge-tokens <dir>
                            同时清除 Verdaccio token 库中该用户的 token）

分组:
  group:add <name>          新建分组（--owner 指定拥有者，缺省为 --as 的管理员）
  group:rename <old> <new>  重命名分组
  group:remove <name>       删除分组及其成员/scope 关联（交互确认，或用 --force）
  group:list                列出全部分组
  group:members <name>      列出分组成员
  group:add-member <g> <u>   添加分组成员
  group:remove-member <g> <u> 移除分组成员

包授权:
  grant <pkg> user:<u>|group:<g>   授予用户/分组对某包的访问权（同时登记该包）
  revoke <pkg> user:<u>|group:<g>  撤销授权
  pkg:list [package]               查看包授权明细（可只看某个包）

审计:
  audit:list [limit]          查看最近的审计事件（默认 50 条，倒序）

备份与迁移:
  export [--out file]         导出全部账号为 JSON（含口令哈希，等同密码库，注意保管）
  import <file|->             从 JSON 导入账号（--on-duplicate error|skip|overwrite）

公共选项:
  --db <url>                SQLite 位置（默认 file:./data/verdaccio.db）
  --as <admin>              以该管理员身份执行（校验其口令与角色，必填）
  --admin-password <pw>     非交互模式指定管理员口令（会留在 shell 历史，慎用）
  --secret <salt>           PBKDF2 盐值（默认取环境变量 AUTH_SQLITE_PASSWORD_SECRET）
  --password <pw>           非交互模式指定新口令（会留在 shell 历史，慎用）
  --role <admin|user>       add 时指定角色；缺省：首个用户 admin，其余 user
  --owner <username>        group:add 时指定拥有者（缺省为 --as 的管理员）
  --force                   删除时跳过确认
  --purge-tokens <dir>      remove 时清理该 storage 目录下 .token-db.json 中
                             对应用户的 token（auth 库的 SQLite 不存 token）
  -h, --help                显示帮助

示例:
  pnpm user:add alice                       # 空库首用户自动成为 admin
  pnpm user:list --as alice                 # 校验 alice 的管理员口令后列出
  pnpm user:set-role bob admin --as alice
  pnpm user:remove bob --force --as alice
  pnpm group:add team-a --as alice          # 由 alice 拥有的分组
  pnpm group:members team-a --as alice
  pnpm grant my-pkg group:team-a --as alice
  pnpm revoke my-pkg user:bob --as alice
  pnpm pkg:list --as alice
`;

// kebab-case 选项名转 camelCase 键名（--admin-password -> adminPassword）
function toCamel(name) {
	return name.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
}

function parseArgs(argv) {
	const options = { positional: [] };
	for (let i = 0; i < argv.length; i++) {
		const arg = argv[i];
		if (['--db', '--secret', '--password', '--as', '--admin-password', '--role', '--owner', '--out', '--on-duplicate', '--purge-tokens'].includes(arg)) {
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

/** 解析授权目标 user:<name> | group:<name> */
function parseGrantTarget(spec) {
	const idx = spec.indexOf(':');
	if (idx <= 0 || idx === spec.length - 1) {
		throw new Error(`非法授权目标 "${spec}"（应为 user:<name> 或 group:<name>）`);
	}
	return { kind: spec.slice(0, idx), name: spec.slice(idx + 1) };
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
		throw new Error(`无法解析 ${file}（不是合法 JSON）：已中止，未做修改以免破坏 Verdaccio token 库`);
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

/** 解析 group:add 的拥有者：--owner 优先，否则为 --as 的管理员 */
function resolveGroupOwner(store, options) {
	const ownerName = options.owner ?? options.as;
	if (!ownerName) {
		throw new Error('请通过 --owner 指定分组拥有者，或以 --as <admin> 执行（默认由其拥有）');
	}
	const owner = store.findByUsername(ownerName);
	if (!owner) {
		throw new Error(`拥有者 ${ownerName} 不存在`);
	}
	return owner;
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
		if (options.purgeTokens) {
			const result = await purgeUserTokens(options.purgeTokens, username);
			if (result.found) {
				process.stdout.write(`已清除 ${username} 在 Verdaccio token 库中的 ${result.removed} 个 token\n`);
			} else {
				process.stdout.write(`未发现 ${username} 的 token 记录（.token-db.json 不存在或无该用户）\n`);
			}
		}
		process.stdout.write(`用户 ${username} 已删除\n`);
	},

	async 'group:add'(options, args, store) {
		const name = args[0];
		if (!name) throw new Error('缺少分组名');
		if (store.findGroupByName(name)) {
			throw new Error(`分组 ${name} 已存在`);
		}
		const owner = resolveGroupOwner(store, options);
		store.createGroup(name, owner.id);
		process.stdout.write(`分组 ${name} 创建成功（owner=${owner.username}）\n`);
	},

	async 'group:rename'(options, args, store) {
		const [oldName, newName] = args;
		if (!oldName || !newName) throw new Error('用法: group:rename <old> <new>');
		const group = store.findGroupByName(oldName);
		if (!group) throw new Error(`分组 ${oldName} 不存在`);
		if (oldName !== newName && store.findGroupByName(newName)) {
			throw new Error(`分组名 ${newName} 已被占用`);
		}
		store.renameGroup(group.id, newName);
		process.stdout.write(`分组 ${oldName} 已重命名为 ${newName}\n`);
	},

	async 'group:remove'(options, args, store) {
		const name = args[0];
		if (!name) throw new Error('缺少分组名');
		const group = store.findGroupByName(name);
		if (!group) throw new Error(`分组 ${name} 不存在`);
		if (!options.force) {
			const ok = await confirm(`确认删除分组 ${name} 及其成员与授权关联？(y/N) `);
			if (!ok) {
				process.stdout.write('已取消\n');
				return;
			}
		}
		store.deleteGroupCascade(group.id);
		process.stdout.write(`分组 ${name} 已删除\n`);
	},

	async 'group:list'(options, args, store) {
		const groups = store.listGroups();
		if (groups.length === 0) {
			process.stdout.write('（暂无分组）\n');
			return;
		}
		const nameOf = new Map(store.listUsers().map(row => [row.id, row.username]));
		process.stdout.write(['id', 'name', 'owner', 'members'].join('\t') + '\n');
		for (const group of groups) {
			process.stdout.write(
				`${group.id}\t${group.name}\t${nameOf.get(group.owner_id) ?? group.owner_id}\t${store.groupMembers(group.id).length}\n`,
			);
		}
	},

	async 'group:members'(options, args, store) {
		const name = args[0];
		if (!name) throw new Error('缺少分组名');
		const group = store.findGroupByName(name);
		if (!group) throw new Error(`分组 ${name} 不存在`);
		const members = store.groupMembers(group.id);
		process.stdout.write(members.length > 0 ? `${members.join('\n')}\n` : '（暂无成员）\n');
	},

	async 'group:add-member'(options, args, store) {
		const [groupName, username] = args;
		if (!groupName || !username) throw new Error('用法: group:add-member <group> <username>');
		const group = store.findGroupByName(groupName);
		if (!group) throw new Error(`分组 ${groupName} 不存在`);
		const user = store.findByUsername(username);
		if (!user) throw new Error(`用户 ${username} 不存在`);
		store.addGroupMember(group.id, user.id);
		process.stdout.write(`已将 ${username} 加入分组 ${groupName}\n`);
	},

	async 'group:remove-member'(options, args, store) {
		const [groupName, username] = args;
		if (!groupName || !username) throw new Error('用法: group:remove-member <group> <username>');
		const group = store.findGroupByName(groupName);
		if (!group) throw new Error(`分组 ${groupName} 不存在`);
		const user = store.findByUsername(username);
		if (!user) throw new Error(`用户 ${username} 不存在`);
		store.removeGroupMember(group.id, user.id);
		process.stdout.write(`已将 ${username} 移出分组 ${groupName}\n`);
	},

	async grant(options, args, store) {
		const [pkgName, targetSpec] = args;
		if (!pkgName || !targetSpec) throw new Error('用法: grant <package> user:<name>|group:<name>');
		const target = parseGrantTarget(targetSpec);
		const pkgId = store.registerPackage(pkgName);
		if (target.kind === 'user') {
			const user = store.findByUsername(target.name);
			if (!user) throw new Error(`用户 ${target.name} 不存在`);
			store.grantPackageToUser(pkgId, user.id);
		} else if (target.kind === 'group') {
			const group = store.findGroupByName(target.name);
			if (!group) throw new Error(`分组 ${target.name} 不存在`);
			store.grantPackageToGroup(pkgId, group.id);
		} else {
			throw new Error(`未知授权目标类型 "${target.kind}"（应为 user 或 group）`);
		}
		process.stdout.write(`已授予 ${pkgName} -> ${target.kind}:${target.name}\n`);
	},

	async revoke(options, args, store) {
		const [pkgName, targetSpec] = args;
		if (!pkgName || !targetSpec) throw new Error('用法: revoke <package> user:<name>|group:<name>');
		const target = parseGrantTarget(targetSpec);
		const pkg = store.findPackageByName(pkgName);
		if (!pkg) throw new Error(`包 ${pkgName} 尚未登记（无授权记录）`);
		if (target.kind === 'user') {
			const user = store.findByUsername(target.name);
			if (!user) throw new Error(`用户 ${target.name} 不存在`);
			store.revokePackageFromUser(pkg.id, user.id);
		} else if (target.kind === 'group') {
			const group = store.findGroupByName(target.name);
			if (!group) throw new Error(`分组 ${target.name} 不存在`);
			store.revokePackageFromGroup(pkg.id, group.id);
		} else {
			throw new Error(`未知授权目标类型 "${target.kind}"（应为 user 或 group）`);
		}
		process.stdout.write(`已撤销 ${pkgName} -> ${target.kind}:${target.name}\n`);
	},

	async export(options, args, store) {
		const rows = store.listUserRecords().map(row => ({ username: row.username, password: row.password, role: row.role }));
		const json = `${JSON.stringify(rows, null, 2)}\n`;
		if (options.out) {
			await writeFile(resolve(options.out), json);
			process.stderr.write(`已导出 ${rows.length} 个账号到 ${options.out}（含口令哈希，请按密码库级别保管）\n`);
			return;
		}
		process.stdout.write(json);
	},

	async import(options, args, store) {
		const source = args[0];
		if (!source) throw new Error('用法: import <file|->（- 表示从标准输入读取）');
		let text;
		try {
			text = source === '-' ? await readStdin() : await readFile(source, 'utf8');
		} catch {
			throw new Error(`无法读取文件: ${source}`);
		}
		let data;
		try {
			data = JSON.parse(text);
		} catch {
			throw new Error('JSON 解析失败');
		}
		if (!Array.isArray(data)) {
			throw new Error('导入内容必须是用户对象数组');
		}
		const mode = options.onDuplicate ?? 'error';
		if (!['error', 'skip', 'overwrite'].includes(mode)) {
			throw new Error(`非法 --on-duplicate 值: ${mode}（应为 error / skip / overwrite）`);
		}
		let created = 0;
		let skipped = 0;
		let updated = 0;
		for (const item of data) {
			if (!item || typeof item.username !== 'string' || typeof item.password !== 'string') {
				throw new Error('每条记录必须包含字符串字段 username 与 password');
			}
			const role = item.role ?? 'user';
			assertRole(role);
			const existing = store.findByUsername(item.username);
			if (!existing) {
				store.createUser({ username: item.username, password: item.password, role });
				created++;
			} else if (mode === 'skip') {
				skipped++;
			} else if (mode === 'overwrite') {
				store.updatePassword(existing.id, item.password);
				if (existing.role !== role) {
					store.updateRole(existing.id, role);
				}
				updated++;
			} else {
				throw new Error(`用户 ${item.username} 已存在（可用 --on-duplicate overwrite 覆盖或 skip 跳过）`);
			}
		}
		process.stdout.write(`导入完成：新增 ${created}，更新 ${updated}，跳过 ${skipped}\n`);
	},

	async 'audit:list'(options, args, store) {
		const limit = args[0] === undefined ? 50 : Number(args[0]);
		if (!Number.isInteger(limit) || limit <= 0) throw new Error('limit 必须是正整数');
		const rows = store.listAuditEvents(limit);
		if (rows.length === 0) {
			process.stdout.write('（暂无审计事件）\n');
			return;
		}
		process.stdout.write(['id', 'event', 'username', 'package', 'detail', 'created_at'].join('\t') + '\n');
		for (const row of rows) {
			process.stdout.write(
				`${row.id}\t${row.event}\t${row.username ?? ''}\t${row.package ?? ''}\t${row.detail ?? ''}\t${row.created_at}\n`,
			);
		}
	},

	async 'pkg:list'(options, args, store) {
		const rows = store.listPackageGrants(args[0]);
		if (rows.length === 0) {
			process.stdout.write(args[0] ? `（${args[0]} 暂无授权记录）\n` : '（暂无包授权记录）\n');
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
