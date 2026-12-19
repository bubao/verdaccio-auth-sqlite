import Database from 'better-sqlite3';
import { spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

/**
 * 构造与 verifyPassword 兼容的 v1 哈希。
 *
 * 导入命令只校验哈希形态，但测试数据仍按真实算法生成（同 salt/pepper 口径），
 * 保证导入后的账号可以直接走登录链路。
 */
function v1Hash(password: string, secret = ''): string {
	const salt = crypto.randomBytes(16).toString('hex');
	const digest = crypto.pbkdf2Sync(password, `${salt}:${secret}`, 10000, 64, 'sha512').toString('hex');
	return `v1$10000$${salt}$${digest}`;
}

/**
 * 管理命令（scripts/users.mjs）端到端测试：以子进程方式真实执行 CLI，
 * 操作临时 SQLite 库，覆盖参数解析、鉴权、引导、角色维护与保护规则。
 *
 * 依赖编译产物 lib/；缺失时先自动构建一次（见 beforeAll）。
 */
const ROOT = resolve(__dirname, '..', '..');
const CLI = join(ROOT, 'scripts', 'users.mjs');

let dir: string;
let db: string;

function run(args: string[], env: Record<string, string> = {}) {
	const base: Record<string, string> = { ...process.env, AUTH_SQLITE_PASSWORD_SECRET: 's3cret' };
	delete base.AUTH_SQLITE_ADMIN_TOKEN;
	return spawnSync(process.execPath, [CLI, ...args], {
		cwd: ROOT,
		env: { ...base, ...env },
		encoding: 'utf8',
	});
}

beforeAll(() => {
	if (!existsSync(join(ROOT, 'lib', 'src', 'db', 'index.js'))) {
		spawnSync('pnpm', ['build'], { cwd: ROOT, stdio: 'ignore' });
	}
	dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-cli-'));
	db = `file:${join(dir, 'test.db')}`;
});

afterAll(() => {
	rmSync(dir, { recursive: true, force: true });
});

const SECRET = { AUTH_SQLITE_PASSWORD_SECRET: 's3cret' };

describe('user CLI', () => {
	test('help 输出用法说明', () => {
		const r = run(['--help']);
		expect(r.status).toBe(0);
		expect(r.stdout).toContain('用法');
	});

	test('未知命令报错退出', () => {
		const r = run(['frobnicate']);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('未知命令');
	});

	test('空库 bootstrap：首个用户自动成为 admin', () => {
		const r = run(['add', 'alice', '--db', db, '--password', 'pw1', '--as', 'nobody'], { ...SECRET });
		expect(r.status).toBe(0);
		expect(r.stdout).toContain('role=admin');
	});

	test('重复用户名被拒绝', () => {
		const r = run([
			'add',
			'alice',
			'--db',
			db,
			'--password',
			'x',
			'--secret',
			's3cret',
			'--as',
			'alice',
			'--admin-password',
			'pw1',
		]);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('已存在');
	});

	test('缺少 --as 时拒绝（非空库）', () => {
		const r = run(['list', '--db', db]);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('缺少 --as');
	});

	test('错误的管理员口令被拒绝', () => {
		const r = run(['list', '--db', db, '--as', 'alice', '--admin-password', 'wrong']);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('口令错误');
	});

	test('非 TTY 且未提供 --admin-password 时给出明确提示', () => {
		const r = run(['list', '--db', db, '--as', 'alice']);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('无法读取管理员口令');
	});

	test('新增普通用户 bob', () => {
		const r = run([
			'add',
			'bob',
			'--db',
			db,
			'--password',
			'pw2',
			'--secret',
			's3cret',
			'--as',
			'alice',
			'--admin-password',
			'pw1',
		]);
		expect(r.status).toBe(0);
		expect(r.stdout).toContain('role=user');
	});

	test('普通用户不能执行管理操作', () => {
		const r = run(['list', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('不是管理员');
	});

	test('list 列出全部用户（按 id 升序）', () => {
		const r = run(['list', '--db', db, '--as', 'alice', '--admin-password', 'pw1']);
		expect(r.status).toBe(0);
		expect(r.stdout).toContain('alice\tadmin');
		expect(r.stdout).toContain('bob\tuser');
		expect(r.stdout.indexOf('alice')).toBeLessThan(r.stdout.indexOf('bob'));
	});

	test('set-role 授予与撤销（两名 admin 时允许降级）', () => {
		const grant = run(['set-role', 'bob', 'admin', '--db', db, '--as', 'alice', '--admin-password', 'pw1']);
		expect(grant.status).toBe(0);
		const downgrade = run(['set-role', 'alice', 'user', '--db', db, '--as', 'alice', '--admin-password', 'pw1']);
		expect(downgrade.status).toBe(0);
	});

	test('最后一名 admin 受保护：拒绝降级与删除', () => {
		const down = run(['set-role', 'bob', 'user', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(down.status).toBe(1);
		expect(down.stderr).toContain('唯一的管理员');
		const del = run(['remove', 'bob', '--db', db, '--as', 'bob', '--admin-password', 'pw2', '--force']);
		expect(del.status).toBe(1);
		expect(del.stderr).toContain('唯一的管理员');
	});

	test('passwd 重置后旧口令失效、新口令可用（以管理员 bob 自改并还原）', () => {
		const reset = run([
			'passwd',
			'bob',
			'--db',
			db,
			'--password',
			'pw2-new',
			'--secret',
			's3cret',
			'--as',
			'bob',
			'--admin-password',
			'pw2',
		]);
		expect(reset.status).toBe(0);
		const oldPw = run(['list', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(oldPw.status).toBe(1);
		const newPw = run(['list', '--db', db, '--as', 'bob', '--admin-password', 'pw2-new']);
		expect(newPw.status).toBe(0);
		// 还原，避免影响后续用例
		const restore = run([
			'passwd',
			'bob',
			'--db',
			db,
			'--password',
			'pw2',
			'--secret',
			's3cret',
			'--as',
			'bob',
			'--admin-password',
			'pw2-new',
		]);
		expect(restore.status).toBe(0);
	});

	test('passwd 目标用户不存在时报错', () => {
		const r = run([
			'passwd',
			'ghost',
			'--db',
			db,
			'--password',
			'x',
			'--secret',
			's3cret',
			'--as',
			'bob',
			'--admin-password',
			'pw2',
		]);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('不存在');
	});

	test('get 展示用户详情', () => {
		const r = run(['get', 'alice', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(r.status).toBe(0);
		expect(r.stdout).toContain('username:  alice');
		expect(r.stdout).toContain('role:      user');
	});

	test('分组流：创建、加成员、列出成员与列表', () => {
		const add = run(['group:add', 'team-a', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(add.status).toBe(0);
		expect(add.stdout).toContain('owner=bob');
		const dup = run(['group:add', 'team-a', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(dup.status).toBe(1);
		expect(dup.stderr).toContain('已存在');
		const member = run([
			'group:add-member',
			'team-a',
			'alice',
			'--db',
			db,
			'--as',
			'bob',
			'--admin-password',
			'pw2',
		]);
		expect(member.status).toBe(0);
		const members = run(['group:members', 'team-a', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(members.status).toBe(0);
		expect(members.stdout).toContain('alice');
		const list = run(['group:list', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(list.stdout).toContain('team-a\tbob');
	});

	test('包授权流：授予用户与分组、明细、撤销', () => {
		const grantUser = run(['grant', 'pkg-a', 'user:alice', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(grantUser.status).toBe(0);
		const grantGroup = run([
			'grant',
			'pkg-a',
			'group:team-a',
			'--db',
			db,
			'--as',
			'bob',
			'--admin-password',
			'pw2',
		]);
		expect(grantGroup.status).toBe(0);
		const listAll = run(['pkg:list', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(listAll.status).toBe(0);
		expect(listAll.stdout).toMatch(/pkg-a\s+alice(\s|$)/);
		expect(listAll.stdout).toMatch(/pkg-a\s+bob\s+team-a/);
		const revokeUser = run(['revoke', 'pkg-a', 'user:alice', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(revokeUser.status).toBe(0);
		const after = run(['pkg:list', 'pkg-a', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(after.stdout).not.toContain('alice');
		expect(after.stdout).toContain('team-a');
	});

	test('非法授权目标被拒绝', () => {
		const r = run(['grant', 'pkg-x', 'alice', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('非法授权目标');
	});

	test('分组重命名与删除（清理授权关联）', () => {
		const rename = run(['group:rename', 'team-a', 'team-b', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(rename.status).toBe(0);
		const del = run(['group:remove', 'team-b', '--db', db, '--as', 'bob', '--admin-password', 'pw2', '--force']);
		expect(del.status).toBe(0);
		const grants = run(['pkg:list', 'pkg-a', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(grants.stdout).toContain('暂无授权记录');
	});

	test('audit:list 空态提示与参数校验', () => {
		const empty = run(['audit:list', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(empty.status).toBe(0);
		expect(empty.stdout).toContain('暂无审计事件');
		const bad = run(['audit:list', 'abc', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(bad.status).toBe(1);
		expect(bad.stderr).toContain('limit');
	});

	test('非法角色被拒绝', () => {
		const r = run(['set-role', 'alice', 'superuser', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('非法角色');
	});

	test('remove 普通用户成功（--force 跳过确认）', () => {
		const del = run(['remove', 'alice', '--db', db, '--as', 'bob', '--admin-password', 'pw2', '--force']);
		expect(del.status).toBe(0);
		const list = run(['list', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(list.stdout).not.toContain('alice');
	});

	test('删除不存在的用户报错', () => {
		const r = run(['remove', 'ghost', '--db', db, '--as', 'bob', '--admin-password', 'pw2', '--force']);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('不存在');
	});

	test('export 导出账号 JSON（含口令哈希）', () => {
		const outFile = join(dir, 'users.json');
		const r = run(['export', '--db', db, '--out', outFile, '--as', 'bob', '--admin-password', 'pw2']);
		expect(r.status).toBe(0);
		const data = JSON.parse(readFileSync(outFile, 'utf8')) as Array<{
			username: string;
			password: string;
			role: string;
		}>;
		expect(data).toHaveLength(1);
		expect(data[0]).toMatchObject({ username: 'bob', role: 'admin' });
		expect(typeof data[0].password).toBe('string');
	});

	test('import 拒绝明文口令（仅接受哈希）', () => {
		const file = join(dir, 'plain.json');
		writeFileSync(file, JSON.stringify([{ username: 'mallory', password: 'plaintext-pw', role: 'user' }]));
		const r = run(['import', file, '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('不是哈希');
		// 明文不得落库
		const list = run(['list', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(list.stdout).not.toContain('mallory');
	});

	test('import 默认遇到已存在用户报错', () => {
		const file = join(dir, 'dup.json');
		writeFileSync(file, JSON.stringify([{ username: 'bob', password: v1Hash('x'), role: 'admin' }]));
		const r = run(['import', file, '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('已存在');
	});

	test('import 支持 skip 跳过与新增用户', () => {
		const file = join(dir, 'mixed.json');
		writeFileSync(
			file,
			JSON.stringify([
				{ username: 'bob', password: v1Hash('whatever'), role: 'admin' },
				{ username: 'dave', password: v1Hash('h-dave'), role: 'user' },
			]),
		);
		const r = run(['import', file, '--db', db, '--as', 'bob', '--admin-password', 'pw2', '--on-duplicate', 'skip']);
		expect(r.status).toBe(0);
		expect(r.stdout).toContain('新增 1');
		expect(r.stdout).toContain('跳过 1');
		const list = run(['list', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(list.stdout).toContain('dave');
	});

	test('remove --purge-tokens 同步清理 .token-db.json 中该用户的 token', () => {
		const add = run(['add', 'eve', '--db', db, '--as', 'bob', '--admin-password', 'pw2', '--password', 'pw3']);
		expect(add.status).toBe(0);
		const storageDir = join(dir, 'storage');
		mkdirSync(storageDir);
		const tokenDb = join(storageDir, '.token-db.json');
		writeFileSync(tokenDb, JSON.stringify({ eve: [{ key: 'k1' }, { key: 'k2' }], bob: [{ key: 'kb' }], dave: [] }));

		const del = run([
			'remove',
			'eve',
			'--db',
			db,
			'--as',
			'bob',
			'--admin-password',
			'pw2',
			'--force',
			'--purge-tokens',
			storageDir,
		]);
		expect(del.status).toBe(0);
		expect(del.stdout).toContain('已清除 eve');
		expect(del.stdout).toContain('2 个 token');
		const after = JSON.parse(readFileSync(tokenDb, 'utf8')) as Record<string, unknown>;
		expect(after.eve).toBeUndefined();
		expect(after.bob).toEqual([{ key: 'kb' }]);
		// 原子写回未留临时文件
		expect(existsSync(`${tokenDb}.tmp-${process.pid}`)).toBe(false);
	});

	test('remove --purge-tokens 在无 token 库时安全提示', () => {
		const emptyStorage = join(dir, 'empty-storage');
		mkdirSync(emptyStorage);
		const del = run([
			'remove',
			'dave',
			'--db',
			db,
			'--as',
			'bob',
			'--admin-password',
			'pw2',
			'--force',
			'--purge-tokens',
			emptyStorage,
		]);
		expect(del.status).toBe(0);
		expect(del.stdout).toContain('未发现 dave 的 token 记录');
	});

	test('import 预校验失败整批不落库（阶段一先于任何写入）', () => {
		const file = join(dir, 'partial.json');
		writeFileSync(
			file,
			JSON.stringify([
				{ username: 'carol', password: v1Hash('h-carol'), role: 'user' },
				{ username: 'mallory', password: 'plaintext-pw', role: 'user' },
			]),
		);
		const r = run(['import', file, '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('不是哈希');
		// 第一条合法记录也不得落库：阶段一全量预校验，未通过前不开事务
		const list = run(['list', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(list.stdout).not.toContain('carol');
	});

	test('import overwrite 覆盖密码与角色', () => {
		const importedHash = v1Hash('new-admin-pw');
		const file = join(dir, 'overwrite.json');
		writeFileSync(file, JSON.stringify([{ username: 'bob', password: importedHash, role: 'user' }]));
		const r = run([
			'import',
			file,
			'--db',
			db,
			'--as',
			'bob',
			'--admin-password',
			'pw2',
			'--on-duplicate',
			'overwrite',
		]);
		expect(r.status).toBe(0);
		expect(r.stdout).toContain('更新 1');
		// 直接查库断言（此时 bob 已非 admin，走 CLI export 会因权限失败）
		const raw = new Database(db.replace(/^file:/, ''));
		try {
			const bob = raw.prepare('SELECT role, password FROM users WHERE username = ?').get('bob') as {
				role: string;
				password: string;
			};
			expect(bob).toEqual({ role: 'user', password: importedHash });
			// 还原 bob 的管理员身份与口令，避免污染后续用例
			raw.prepare('UPDATE users SET role = ?, password = ? WHERE username = ?').run(
				'admin',
				v1Hash('pw2', 's3cret'),
				'bob',
			);
		} finally {
			raw.close();
		}
	});

	test('import 校验非法 JSON 与字段格式', () => {
		const bad = join(dir, 'bad.json');
		writeFileSync(bad, '{not json');
		const r1 = run(['import', bad, '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(r1.status).toBe(1);
		expect(r1.stderr).toContain('JSON 解析失败');
		const bad2 = join(dir, 'bad2.json');
		writeFileSync(bad2, JSON.stringify([{ username: 1 }]));
		const r2 = run(['import', bad2, '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(r2.status).toBe(1);
		expect(r2.stderr).toContain('username');
	});

	// 注意：db 在 beforeAll 中赋值，必须延迟求值
	const adminArgs = () => ['--db', db, '--as', 'bob', '--admin-password', 'pw2'];

	test('db:backup 生成可查询副本；目标存在时报错，--force 可覆盖', () => {
		const target = join(dir, 'snapshot.db');
		const ok = run(['db:backup', target, ...adminArgs()]);
		expect(ok.status).toBe(0);
		expect(ok.stdout).toContain('备份完成');
		const copy = new Database(target, { readonly: true });
		expect((copy.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n).toBeGreaterThanOrEqual(1);
		copy.close();

		const dup = run(['db:backup', target, ...adminArgs()]);
		expect(dup.status).toBe(1);
		expect(dup.stderr).toContain('已存在');

		const forced = run(['db:backup', target, '--force', ...adminArgs()]);
		expect(forced.status).toBe(0);

		const missing = run(['db:backup', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(missing.status).toBe(1);
		expect(missing.stderr).toContain('用法');
	});

	test('audit:export 支持 json / csv / --out，且校验 --format', () => {
		// CLI 本身不写审计，直接造一条事件用于导出验证
		const rawDb = new Database(db.replace(/^file:/, ''));
		rawDb.prepare("INSERT INTO audit_events (event, username) VALUES ('auth.success', 'bob')").run();
		rawDb.close();
		const json = run(['audit:export', ...adminArgs()]);
		expect(json.status).toBe(0);
		const parsed = JSON.parse(json.stdout) as unknown[];
		expect(Array.isArray(parsed)).toBe(true);

		const csv = run(['audit:export', '--format', 'csv', ...adminArgs()]);
		expect(csv.status).toBe(0);
		expect(csv.stdout.split('\n')[0]).toBe('id,event,username,package,detail,created_at');

		const outFile = join(dir, 'audit.csv');
		const toFile = run(['audit:export', '--format', 'csv', '--out', outFile, ...adminArgs()]);
		expect(toFile.status).toBe(0);
		expect(readFileSync(outFile, 'utf8')).toContain('auth.success');

		const bad = run(['audit:export', '--format', 'xml', ...adminArgs()]);
		expect(bad.status).toBe(1);
		expect(bad.stderr).toContain('--format');
	});

	test('audit:prune 校验参数并按日期清理', () => {
		const noArg = run(['audit:prune', ...adminArgs()]);
		expect(noArg.status).toBe(1);
		expect(noArg.stderr).toContain('--before');
		const badFmt = run(['audit:prune', '--before', '2026/01/01', ...adminArgs()]);
		expect(badFmt.status).toBe(1);
		expect(badFmt.stderr).toContain('--before');

		run(['list', ...adminArgs()]); // 确保至少一条事件
		const purged = run(['audit:prune', '--before', '2099-01-01', ...adminArgs()]);
		expect(purged.status).toBe(0);
		expect(purged.stdout).toMatch(/已清理 \d+ 条/);
		const after = run(['audit:export', ...adminArgs()]);
		expect(JSON.parse(after.stdout)).toEqual([]);
	});

	test('security:status：空态与存在失败计数的展示', () => {
		const empty = run(['security:status', ...adminArgs()]);
		expect(empty.status).toBe(0);
		expect(empty.stdout).toContain('无失败计数');

		const rawPath = db.replace(/^file:/, '');
		const rawDb = new Database(rawPath);
		rawDb
			.prepare('INSERT INTO login_attempts (username, fails, locked_until) VALUES (?, ?, ?)')
			.run('bob', 4, Date.now() + 15 * 60_000);
		rawDb.close();
		const nonEmpty = run(['security:status', ...adminArgs()]);
		expect(nonEmpty.status).toBe(0);
		expect(nonEmpty.stdout).toContain('bob\t4');
		expect(nonEmpty.stdout).toContain('remaining_min');
	});

	test('tokens:list：缺参 / 无记录 / 正常列出', () => {
		const noStorage = run(['tokens:list', 'bob', ...adminArgs()]);
		expect(noStorage.status).toBe(1);
		expect(noStorage.stderr).toContain('--storage');

		const storageDir = join(dir, 'tok-storage');
		mkdirSync(storageDir);
		const noFile = run(['tokens:list', 'bob', '--storage', storageDir, ...adminArgs()]);
		expect(noFile.status).toBe(0);
		expect(noFile.stdout).toContain('未发现 bob 的 token 记录');

		const tokenDb = join(storageDir, '.token-db.json');
		writeFileSync(tokenDb, JSON.stringify({ bob: [{ key: 'abc', created: '2026-01-01' }] }));
		const listed = run(['tokens:list', 'bob', '--storage', storageDir, ...adminArgs()]);
		expect(listed.status).toBe(0);
		expect(listed.stdout).toContain('"key":"abc"');

		const broken = join(dir, 'broken-storage');
		mkdirSync(broken);
		writeFileSync(join(broken, '.token-db.json'), '{not json');
		const bad = run(['tokens:list', 'bob', '--storage', broken, ...adminArgs()]);
		expect(bad.status).toBe(1);
		expect(bad.stderr).toContain('无法解析');
	});

	test('invite:create / list / revoke 全流程与参数校验', () => {
		const noAs = run(['invite:create', '--db', db]);
		expect(noAs.status).toBe(1);
		expect(noAs.stderr).toContain('--as');

		const badExpires = run(['invite:create', '--expires-in', 'x', ...adminArgs()]);
		expect(badExpires.status).toBe(1);
		expect(badExpires.stderr).toContain('--expires-in');

		const created = run(['invite:create', '--note', 'onboarding', ...adminArgs()]);
		expect(created.status).toBe(0);
		const code = (created.stdout.match(/邀请码已创建：(\S+)/) ?? [])[1];
		expect(code).toBeTruthy();

		const withExpiry = run(['invite:create', '--expires-in', '7', ...adminArgs()]);
		expect(withExpiry.status).toBe(0);
		expect(withExpiry.stdout).toContain('有效期至');

		const list = run(['invite:list', ...adminArgs()]);
		expect(list.status).toBe(0);
		expect(list.stdout).toContain(code!);

		const revoked = run(['invite:revoke', code!, ...adminArgs()]);
		expect(revoked.status).toBe(0);
		const afterList = run(['invite:list', ...adminArgs()]);
		expect(afterList.stdout).not.toContain(code!);

		const ghost = run(['invite:revoke', 'nope', ...adminArgs()]);
		expect(ghost.status).toBe(1);
		expect(ghost.stderr).toContain('不存在');
	});

	test('CLI 密码策略：AUTH_SQLITE_PASSWORD_* 环境变量对 add/passwd 生效', () => {
		const weak = run(['add', 'weakling', '--password', 'short', ...adminArgs()], {
			AUTH_SQLITE_PASSWORD_MIN_LENGTH: '8',
		});
		expect(weak.status).toBe(1);
		expect(weak.stderr).toContain('不符合策略');

		const strong = run(['add', 'strongling', '--password', 'long-enough', ...adminArgs()], {
			AUTH_SQLITE_PASSWORD_MIN_LENGTH: '8',
		});
		expect(strong.status).toBe(0);

		const weakPasswd = run(['passwd', 'strongling', '--password', 'short', ...adminArgs()], {
			AUTH_SQLITE_PASSWORD_REQUIRE_NUMBER: 'true',
		});
		expect(weakPasswd.status).toBe(1);
		expect(weakPasswd.stderr).toContain('数字');

		// 未设置策略时不受影响
		const free = run(['add', 'freeuser', '--password', 'x', ...adminArgs()]);
		expect(free.status).toBe(0);
	});

	test('--locale-dir：加载自定义语言并按标签渲染；坏目录给出本地化报错', () => {
		const dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-locale-cli-'));
		try {
			writeFileSync(join(dir, 'zz.json'), JSON.stringify({ 'cli.error.limit_positive': 'LIMIT-BAD' }));
			const ok = run([
				'audit:list',
				'abc',
				'--db',
				db,
				'--as',
				'bob',
				'--admin-password',
				'pw2',
				'--locale',
				'zz',
				'--locale-dir',
				dir,
			]);
			expect(ok.status).toBe(1);
			expect(ok.stderr).toContain('LIMIT-BAD');
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}

		const bad = run(['--locale-dir', join(dir, 'missing'), 'frobnicate']);
		expect(bad.status).toBe(1);
		expect(bad.stderr).toContain('语言目录加载失败');
	});

	test('缺省 cwd/locales 存在即自动加载自定义语言（b7_a）', () => {
		const dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-default-locale-'));
		try {
			mkdirSync(join(dir, 'locales'));
			writeFileSync(join(dir, 'locales', 'fr-FR.json'), JSON.stringify({ cli: { help: 'AIDE PERSONNALISEE' } }));
			const r = spawnSync(process.execPath, [CLI, '--locale', 'fr-FR', '--help'], {
				cwd: dir,
				env: { ...process.env, AUTH_SQLITE_PASSWORD_SECRET: 's3cret' },
				encoding: 'utf8',
			});
			expect(r.status).toBe(0);
			expect(r.stdout).toContain('AIDE PERSONNALISEE');
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test('缺省 cwd/locales 内容非法时报错退出（与插件同口径，不静默降级）', () => {
		const dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-bad-locale-'));
		try {
			mkdirSync(join(dir, 'locales'));
			writeFileSync(join(dir, 'locales', 'zh-CN.json'), '{not json');
			const r = spawnSync(process.execPath, [CLI, '--help'], {
				cwd: dir,
				env: { ...process.env, AUTH_SQLITE_PASSWORD_SECRET: 's3cret' },
				encoding: 'utf8',
			});
			expect(r.status).toBe(1);
			expect(r.stderr).toContain('语言目录加载失败');
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test('user:disable / user:enable：禁用后管理鉴权被拒、展示、恢复与唯一管理员保护', () => {
		// 独立临时库，避免影响其他用例共享的 db
		const caseDb = `file:${join(dir, 'disabled-case.db')}`;
		const admin = ['--db', caseDb, '--as', 'carol', '--admin-password', 'pw1'];
		const bootstrap = run(['add', 'carol', '--password', 'pw1', '--db', caseDb], { ...SECRET });
		expect(bootstrap.status).toBe(0);
		const addDave = run([
			'add',
			'dave',
			'--password',
			'pw2',
			'--db',
			caseDb,
			'--as',
			'carol',
			'--admin-password',
			'pw1',
		]);
		expect(addDave.status).toBe(0);
		// 提为 admin，确保禁用后命中「已禁用」分支而非「不是管理员」
		const promote = run(['set-role', 'dave', 'admin', ...admin]);
		expect(promote.status).toBe(0);

		// 禁用：成功并在 list/get 中体现
		const dis = run(['user:disable', 'dave', ...admin]);
		expect(dis.status).toBe(0);
		expect(dis.stdout).toContain('已禁用');
		const list = run(['list', ...admin]);
		expect(list.status).toBe(0);
		expect(list.stdout).toContain('disabled_at');
		const daveLine = list.stdout.split('\n').find((line) => line.includes('\tdave\t'));
		expect(daveLine).toBeTruthy();
		expect(daveLine!.split('\t')[4]).not.toBe('');
		const getDisabled = run(['get', 'dave', ...admin]);
		expect(getDisabled.status).toBe(0);
		expect(getDisabled.stdout).toMatch(/disabled:\s+\S/);
		expect(getDisabled.stdout).not.toContain('disabled:  （无）');

		// 被禁用账号即使口令正确也无法执行管理操作
		const refused = run(['list', '--db', caseDb, '--as', 'dave', '--admin-password', 'pw2']);
		expect(refused.status).toBe(1);
		expect(refused.stderr).toContain('已被禁用');

		// 恢复启用后可正常鉴权，展示回到（无）
		const en = run(['user:enable', 'dave', ...admin]);
		expect(en.status).toBe(0);
		expect(en.stdout).toContain('已恢复启用');
		const restored = run(['list', '--db', caseDb, '--as', 'dave', '--admin-password', 'pw2']);
		expect(restored.status).toBe(0);
		const getEnabled = run(['get', 'dave', ...admin]);
		expect(getEnabled.stdout).toContain('disabled:  （无）');

		// 唯一处于启用状态的管理员不能自禁：先重新禁用 dave，使 carol 成为独苗
		const reDisable = run(['user:disable', 'dave', ...admin]);
		expect(reDisable.status).toBe(0);
		const self = run(['user:disable', 'carol', ...admin]);
		expect(self.status).toBe(1);
		expect(self.stderr).toContain('唯一处于启用状态的管理员');

		// 目标不存在时报错
		const ghost = run(['user:disable', 'ghost', ...admin]);
		expect(ghost.status).toBe(1);
		expect(ghost.stderr).toContain('不存在');
	});

	test('db:restore：完整性校验、恢复落库、覆盖需 --force 与源/目标同源保护', () => {
		const sourceDb = `file:${join(dir, 'restore-src.db')}`;
		const targetDb = `file:${join(dir, 'restore-dst.db')}`;
		const snapshot = join(dir, 'restore-snap.db');
		const srcAdmin = ['--db', sourceDb, '--as', 'carol', '--admin-password', 'pw1'];
		expect(run(['add', 'carol', '--password', 'pw1', '--db', sourceDb]).status).toBe(0);
		expect(run(['add', 'bob', '--password', 'pw2', ...srcAdmin]).status).toBe(0);
		expect(run(['db:backup', snapshot, ...srcAdmin]).status).toBe(0);

		// 恢复到不存在的目标：成功且数据完整
		const fresh = run(['db:restore', snapshot, '--db', targetDb]);
		expect(fresh.status).toBe(0);
		expect(fresh.stdout).toContain('恢复完成');
		const restoredList = run(['list', '--db', targetDb, '--as', 'carol', '--admin-password', 'pw1']);
		expect(restoredList.status).toBe(0);
		expect(restoredList.stdout).toContain('carol\tadmin');
		expect(restoredList.stdout).toContain('bob\tuser');

		// 覆盖已存在的目标需要 --force（且仍需管理员鉴权）
		const noForce = run(['db:restore', snapshot, '--db', targetDb, '--as', 'carol', '--admin-password', 'pw1']);
		expect(noForce.status).toBe(1);
		expect(noForce.stderr).toContain('已存在');
		const forced = run([
			'db:restore',
			snapshot,
			'--db',
			targetDb,
			'--force',
			'--as',
			'carol',
			'--admin-password',
			'pw1',
		]);
		expect(forced.status).toBe(0);
		// 鉴权失败时即使 --force 也不恢复
		const wrongPw = run([
			'db:restore',
			snapshot,
			'--db',
			targetDb,
			'--force',
			'--as',
			'carol',
			'--admin-password',
			'bad',
		]);
		expect(wrongPw.status).toBe(1);

		// 源文件缺失 / 损坏 / 与目标同源
		const missing = run([
			'db:restore',
			join(dir, 'nope.db'),
			'--db',
			targetDb,
			'--force',
			'--as',
			'carol',
			'--admin-password',
			'pw1',
		]);
		expect(missing.status).toBe(1);
		expect(missing.stderr).toContain('备份文件不存在');
		writeFileSync(join(dir, 'corrupt.db'), 'not a sqlite database');
		const corrupt = run([
			'db:restore',
			join(dir, 'corrupt.db'),
			'--db',
			`file:${join(dir, 'another.db')}`,
			'--as',
			'x',
		]);
		expect(corrupt.status).toBe(1);
		expect(corrupt.stderr).toContain('完整性校验');
		const same = run(['db:restore', snapshot, '--db', snapshot, '--as', 'carol', '--admin-password', 'pw1']);
		expect(same.status).toBe(1);
		expect(same.stderr).toContain('同一个文件');
	});
});
