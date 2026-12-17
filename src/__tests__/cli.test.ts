import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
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
});
