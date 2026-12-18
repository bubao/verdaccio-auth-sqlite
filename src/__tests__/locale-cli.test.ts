import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

/**
 * 语言目录工具（scripts/locale.mjs）端到端测试：以子进程真实执行，
 * 覆盖 dump 导出（含 YAML 合并、--out）与 check 校验（未知键 / 缺键 / --strict）。
 *
 * 依赖编译产物 lib/；缺失时先自动构建一次（见 beforeAll）。
 */
const ROOT = resolve(__dirname, '..', '..');
const CLI = join(ROOT, 'scripts', 'locale.mjs');

function run(args: string[], env: Record<string, string> = {}) {
	return spawnSync(process.execPath, [CLI, ...args], {
		cwd: ROOT,
		env: { ...process.env, AUTH_SQLITE_LOCALE: 'zh-CN', ...env },
		encoding: 'utf8',
	});
}

beforeAll(() => {
	if (!existsSync(join(ROOT, 'lib', 'src', 'i18n', 'index.js'))) {
		spawnSync('pnpm', ['build'], { cwd: ROOT, stdio: 'ignore' });
	}
});

describe('locale:dump', () => {
	test('默认导出 zh-CN 当前生效文案为 JSON', () => {
		const r = run(['dump']);
		expect(r.status).toBe(0);
		const table = JSON.parse(r.stdout);
		expect(table['ui.title']).toBe('auth-sqlite 管理台');
		expect(table['error.generic']).toBe('出错了，请稍后重试');
	});

	test('--locale en-US 输出英文文案', () => {
		const r = run(['dump', '--locale', 'en-US']);
		expect(r.status).toBe(0);
		expect(JSON.parse(r.stdout)['ui.nav.users']).toBe('Users');
	});

	test('--locale-dir + YAML 嵌套写法合并到内置', () => {
		const dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-dump-'));
		try {
			writeFileSync(join(dir, 'zh-CN.yaml'), 'error:\n  generic: yaml 覆盖\nui:\n  nav:\n    users: 用户列表\n');
			const r = run(['dump', '--locale-dir', dir, '--locale', 'zh-CN']);
			expect(r.status).toBe(0);
			const table = JSON.parse(r.stdout);
			expect(table['error.generic']).toBe('yaml 覆盖');
			expect(table['ui.nav.users']).toBe('用户列表');
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test('--out 写文件并打印摘要', () => {
		const out = join(tmpdir(), `auth-sqlite-dump-${process.pid}.json`);
		const r = run(['dump', '--out', out]);
		expect(r.status).toBe(0);
		expect(r.stdout).toContain('已导出');
		const table = JSON.parse(readFileSync(out, 'utf8'));
		expect(table['ui.nav.users']).toBe('用户');
		rmSync(out, { force: true });
	});
});

describe('locale:check', () => {
	test('干净目录校验通过', () => {
		const dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-check-'));
		try {
			writeFileSync(join(dir, 'zh-CN.yaml'), 'error:\n  generic: ok\n');
			const r = run(['check', dir]);
			expect(r.status).toBe(0);
			expect(r.stdout).toContain('校验通过');
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test('未知键失败：退出码 1 且列出键名', () => {
		const dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-check-'));
		try {
			writeFileSync(join(dir, 'zh-CN.json'), JSON.stringify({ 'ui.typo': 'x' }));
			const r = run(['check', dir]);
			expect(r.status).toBe(1);
			expect(r.stdout).toContain('未知键');
			expect(r.stdout).toContain('ui.typo');
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test('自定义语言缺键：默认仅提示；--strict 视为失败', () => {
		const dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-check-'));
		try {
			writeFileSync(join(dir, 'fr-FR.yml'), 'error:\n  generic: erreur\n');
			const loose = run(['check', dir]);
			expect(loose.status).toBe(0);
			expect(loose.stdout).toContain('未翻译');

			const strict = run(['check', dir, '--strict']);
			expect(strict.status).toBe(1);
			expect(strict.stdout).toContain('--strict');
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test('目录不存在报错退出 1', () => {
		const r = run(['check', join(tmpdir(), 'missing-locale-dir-xyz')]);
		expect(r.status).toBe(1);
		expect(r.stderr).toContain('语言目录加载失败');
	});
});

describe('用法提示', () => {
	test('无命令 / check 缺少目录参数时打印用法并退出 1', () => {
		for (const args of [[], ['check']]) {
			const r = run(args);
			expect(r.status).toBe(1);
			expect(r.stderr).toContain('用法');
		}
	});
});
