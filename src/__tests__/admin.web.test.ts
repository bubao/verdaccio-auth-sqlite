import { existsSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { ADMIN_STATIC_DIR, createAdminMountMiddleware, createAdminWebHandler, resolveStaticFile } from '../admin/web';

/** 构造一个只记录状态的最小 Express Response 替身 */
function makeRes() {
	const res: any = {
		statusCode: 200,
		headers: {} as Record<string, string>,
		body: undefined as unknown,
		ended: false,
		status(code: number) {
			this.statusCode = code;
			return this;
		},
		setHeader(key: string, value: string) {
			this.headers[key] = String(value);
			return this;
		},
		end(payload?: unknown) {
			this.body = payload;
			this.ended = true;
			return this;
		},
	};
	return res;
}

function makeReq(url?: string, method?: string) {
	return { url, method } as any;
}

describe('admin web 静态资源服务', () => {
	let dir: string;

	beforeEach(() => {
		dir = mkdtempSync(path.join(tmpdir(), 'auth-sqlite-web-'));
		writeFileSync(path.join(dir, 'index.html'), '<div id="root"></div>');
		writeFileSync(path.join(dir, 'main.js'), 'export const x = 1;');
		writeFileSync(path.join(dir, 'data.txt'), 'plain');
		mkdirSync(path.join(dir, 'sub'));
	});

	afterEach(() => {
		rmSync(dir, { recursive: true, force: true });
	});

	test('ADMIN_STATIC_DIR 指向包内 static 且包含入口与主模块', () => {
		expect(existsSync(ADMIN_STATIC_DIR)).toBe(true);
		expect(existsSync(path.join(ADMIN_STATIC_DIR, 'index.html'))).toBe(true);
		expect(existsSync(path.join(ADMIN_STATIC_DIR, 'main.js'))).toBe(true);
	});

	test('resolveStaticFile 命中普通文件', () => {
		expect(resolveStaticFile('/main.js', dir)).toBe(path.join(dir, 'main.js'));
	});

	test('resolveStaticFile 缺省使用包内 static', () => {
		expect(resolveStaticFile('/main.js')).toBe(path.join(ADMIN_STATIC_DIR, 'main.js'));
	});

	test('resolveStaticFile 拒绝目录', () => {
		expect(resolveStaticFile('/sub', dir)).toBeNull();
	});

	test('resolveStaticFile 拒绝不存在的文件', () => {
		expect(resolveStaticFile('/missing.js', dir)).toBeNull();
	});

	test('resolveStaticFile 拒绝路径逃逸', () => {
		expect(resolveStaticFile('/../secret', dir)).toBeNull();
		expect(resolveStaticFile('/%2e%2e/secret', dir)).toBeNull();
	});

	test('resolveStaticFile 拒绝非法转义', () => {
		expect(resolveStaticFile('/%E0%A4%A', dir)).toBeNull();
	});

	test('resolveStaticFile 空路径解析为目录本身并拒绝', () => {
		expect(resolveStaticFile('', dir)).toBeNull();
	});

	test('GET / 返回入口页', () => {
		const res = makeRes();
		createAdminWebHandler({ staticDir: dir })(makeReq('/'), res);
		expect(res.statusCode).toBe(200);
		expect(res.headers['Content-Type']).toBe('text/html; charset=utf-8');
		expect(String(res.body)).toContain('id="root"');
	});

	test('GET 具体资源带正确 Content-Type', () => {
		const res = makeRes();
		createAdminWebHandler({ staticDir: dir })(makeReq('/main.js'), res);
		expect(res.statusCode).toBe(200);
		expect(res.headers['Content-Type']).toBe('text/javascript; charset=utf-8');
		expect(String(res.body)).toContain('export const');
	});

	test('未知扩展名回退 octet-stream', () => {
		const res = makeRes();
		createAdminWebHandler({ staticDir: dir })(makeReq('/data.txt'), res);
		expect(res.headers['Content-Type']).toBe('application/octet-stream');
	});

	test('缺失资源默认回退入口页', () => {
		const res = makeRes();
		createAdminWebHandler({ staticDir: dir })(makeReq('/nope'), res);
		expect(res.statusCode).toBe(200);
		expect(String(res.body)).toContain('id="root"');
	});

	test('fallbackToIndex=false 时缺失资源返回 404', () => {
		const res = makeRes();
		createAdminWebHandler({ staticDir: dir, fallbackToIndex: false })(makeReq('/missing.js'), res);
		expect(res.statusCode).toBe(404);
		expect(res.ended).toBe(true);
	});

	test('HEAD 只返回头不返回正文', () => {
		const res = makeRes();
		createAdminWebHandler({ staticDir: dir })(makeReq('/main.js', 'HEAD'), res);
		expect(res.statusCode).toBe(200);
		expect(res.headers['Content-Length']).toBe(String('export const x = 1;'.length));
		expect(res.body).toBeUndefined();
	});

	test('非 GET/HEAD 返回 405', () => {
		const res = makeRes();
		createAdminWebHandler({ staticDir: dir })(makeReq('/main.js', 'POST'), res);
		expect(res.statusCode).toBe(405);
	});

	test('读取失败（入口是目录）返回 404', () => {
		const broken = mkdtempSync(path.join(tmpdir(), 'auth-sqlite-web-broken-'));
		try {
			mkdirSync(path.join(broken, 'index.html'));
			const res = makeRes();
			createAdminWebHandler({ staticDir: broken })(makeReq('/'), res);
			expect(res.statusCode).toBe(404);
		} finally {
			rmSync(broken, { recursive: true, force: true });
		}
	});

	test('请求路径去掉查询串与 hash', () => {
		const res = makeRes();
		createAdminWebHandler({ staticDir: dir })(makeReq('/main.js?v=1#top'), res);
		expect(res.statusCode).toBe(200);
		expect(String(res.body)).toContain('export const');
	});

	test('url 缺省与空串归一为 / 并返回入口页', () => {
		for (const url of [undefined, '', '?x=1']) {
			const res = makeRes();
			createAdminWebHandler({ staticDir: dir })(makeReq(url), res);
			expect(res.statusCode).toBe(200);
			expect(String(res.body)).toContain('id="root"');
		}
	});
});

describe('createAdminMountMiddleware', () => {
	test('API 前缀交给 API 处理器', () => {
		const calls: string[] = [];
		const api = ((_req: unknown, res: any) => {
			calls.push('api');
			res.end('api');
		}) as any;
		const middleware = createAdminMountMiddleware(api, { staticDir: ADMIN_STATIC_DIR });
		for (const url of ['/api/meta', '/api/users', '/api']) {
			const res = makeRes();
			middleware(makeReq(url), res);
			expect(calls).toContain('api');
			expect(String(res.body)).toBe('api');
		}
	});

	test('非 API 前缀交给静态处理器', () => {
		const api = jest.fn() as any;
		const middleware = createAdminMountMiddleware(api, { staticDir: ADMIN_STATIC_DIR });
		const res = makeRes();
		middleware(makeReq('/main.js'), res);
		expect(api).not.toHaveBeenCalled();
		expect(res.statusCode).toBe(200);
		expect(String(res.body)).toContain('boot');
	});

	test('/apiary 不算 API 前缀', () => {
		const api = jest.fn() as any;
		const middleware = createAdminMountMiddleware(api, { staticDir: ADMIN_STATIC_DIR, fallbackToIndex: false });
		const res = makeRes();
		middleware(makeReq('/apiary'), res);
		expect(api).not.toHaveBeenCalled();
		expect(res.statusCode).toBe(404);
	});
});
