import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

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
	if (!existsSync(join(ROOT, 'lib', 'src', 'db.js'))) {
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
		const r = run(['add', 'alice', '--db', db, '--password', 'x', '--secret', 's3cret', '--as', 'alice', '--admin-password', 'pw1']);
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
		const r = run(['add', 'bob', '--db', db, '--password', 'pw2', '--secret', 's3cret', '--as', 'alice', '--admin-password', 'pw1']);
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
		const reset = run(['passwd', 'bob', '--db', db, '--password', 'pw2-new', '--secret', 's3cret', '--as', 'bob', '--admin-password', 'pw2']);
		expect(reset.status).toBe(0);
		const oldPw = run(['list', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(oldPw.status).toBe(1);
		const newPw = run(['list', '--db', db, '--as', 'bob', '--admin-password', 'pw2-new']);
		expect(newPw.status).toBe(0);
		// 还原，避免影响后续用例
		const restore = run(['passwd', 'bob', '--db', db, '--password', 'pw2', '--secret', 's3cret', '--as', 'bob', '--admin-password', 'pw2-new']);
		expect(restore.status).toBe(0);
	});

	test('passwd 目标用户不存在时报错', () => {
		const r = run(['passwd', 'ghost', '--db', db, '--password', 'x', '--secret', 's3cret', '--as', 'bob', '--admin-password', 'pw2']);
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
		const member = run(['group:add-member', 'team-a', 'alice', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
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
		const grantGroup = run(['grant', 'pkg-a', 'group:team-a', '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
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
		const data = JSON.parse(readFileSync(outFile, 'utf8')) as Array<{ username: string; password: string; role: string }>;
		expect(data).toHaveLength(1);
		expect(data[0]).toMatchObject({ username: 'bob', role: 'admin' });
		expect(typeof data[0].password).toBe('string');
	});

	test('import 默认遇到已存在用户报错', () => {
		const file = join(dir, 'dup.json');
		writeFileSync(file, JSON.stringify([{ username: 'bob', password: 'x', role: 'admin' }]));
		const r = run(['import', file, '--db', db, '--as', 'bob', '--admin-password', 'pw2']);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('已存在');
	});

	test('import 支持 skip 跳过与新增用户', () => {
		const file = join(dir, 'mixed.json');
		writeFileSync(
			file,
			JSON.stringify([
				{ username: 'bob', password: 'whatever', role: 'admin' },
				{ username: 'dave', password: 'h-dave', role: 'user' },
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
		writeFileSync(
			tokenDb,
			JSON.stringify({ eve: [{ key: 'k1' }, { key: 'k2' }], bob: [{ key: 'kb' }], dave: [] }),
		);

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
});
