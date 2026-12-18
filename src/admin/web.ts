import { readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import type { Request, Response } from 'express';

/**
 * 管理台前端静态资源服务。
 *
 * 管理台不再占用 Verdaccio 的 theme 槽位，而是由本插件的 middleware 直接挂在
 * `/admin-sqlite/` 下：API 走 `/admin-sqlite/api/*`，其余路径返回 `static/` 里的
 * 入口与资源。前端为无构建的原生 ES module，相对 import 由浏览器按同一前缀解析。
 */

/** 发布包内的 static/（源码态与编译态都是本模块旁的 static 目录） */
export const ADMIN_STATIC_DIR = path.resolve(__dirname, 'static');

/** 扩展名到 Content-Type 的映射 */
const CONTENT_TYPES: Record<string, string> = {
	'.html': 'text/html; charset=utf-8',
	'.js': 'text/javascript; charset=utf-8',
	'.mjs': 'text/javascript; charset=utf-8',
	'.css': 'text/css; charset=utf-8',
	'.json': 'application/json; charset=utf-8',
	'.svg': 'image/svg+xml',
	'.png': 'image/png',
	'.ico': 'image/x-icon',
};

function contentTypeOf(file: string): string {
	return CONTENT_TYPES[path.extname(file).toLowerCase()] ?? 'application/octet-stream';
}

/** 取请求路径（去掉查询串与 hash，空串归一为 `/`） */
function pathnameOf(url: string | undefined): string {
	const raw = url ?? '/';
	const pathname = raw.split(/[?#]/, 1)[0];
	return pathname || '/';
}

/**
 * 把请求路径解析为静态目录内的普通文件。
 *
 * 解码失败、路径逃逸出静态目录、文件不存在或不是普通文件时返回 null。
 * @param urlPath 形如 `/main.js` 的挂载点内路径
 * @param staticDir 静态资源根目录
 */
export function resolveStaticFile(urlPath: string, staticDir: string = ADMIN_STATIC_DIR): string | null {
	let decoded: string;
	try {
		decoded = decodeURIComponent(urlPath);
	} catch {
		return null;
	}
	const target = path.resolve(staticDir, decoded.replace(/^\/+/, ''));
	if (target !== staticDir && !target.startsWith(staticDir + path.sep)) {
		return null;
	}
	try {
		return statSync(target).isFile() ? target : null;
	} catch {
		return null;
	}
}

export interface AdminWebOptions {
	/** 静态资源根目录，缺省为包内 static/ */
	staticDir?: string;
	/** 资源缺失时是否回退到 index.html（适配 hash 路由）；缺省 true */
	fallbackToIndex?: boolean;
}

/**
 * 创建管理台静态资源中间件（仅 GET / HEAD）。
 *
 * 入口 `index.html` 负责挂载 `#root` 并加载 main.js；未知路径回退到入口页，
 * 使 `<url_prefix>/admin-sqlite/` 直达控制台。
 */
export function createAdminWebHandler(options: AdminWebOptions = {}): (req: Request, res: Response) => void {
	const staticDir = options.staticDir ?? ADMIN_STATIC_DIR;
	const fallbackToIndex = options.fallbackToIndex ?? true;
	const indexFile = path.join(staticDir, 'index.html');
	return (req, res) => {
		const method = String(req.method ?? 'GET').toUpperCase();
		if (method !== 'GET' && method !== 'HEAD') {
			res.status(405);
			res.end('Method Not Allowed');
			return;
		}
		const pathname = pathnameOf(req.url);
		const resolved = pathname === '/' ? indexFile : resolveStaticFile(pathname, staticDir);
		const target = resolved ?? (fallbackToIndex ? indexFile : null);
		if (!target) {
			res.status(404);
			res.end('Not Found');
			return;
		}
		let body: Buffer;
		try {
			body = readFileSync(target);
		} catch {
			res.status(404);
			res.end('Not Found');
			return;
		}
		res.status(200);
		res.setHeader('Content-Type', contentTypeOf(target));
		res.setHeader('Content-Length', body.length);
		res.setHeader('Cache-Control', 'no-cache');
		res.end(method === 'HEAD' ? undefined : body);
	};
}

/**
 * 组合 API 与静态资源的同一个挂载处理器。
 *
 * `/api` 与 `/api/*` 交给管理 API；其余交给静态资源中间件。
 * @param apiHandler `toExpressMiddleware` 产出的 API 中间件
 */
export function createAdminMountMiddleware(
	apiHandler: (req: Request, res: Response) => void,
	webOptions?: AdminWebOptions,
): (req: Request, res: Response) => void {
	const webHandler = createAdminWebHandler(webOptions);
	return (req, res) => {
		const pathname = pathnameOf(req.url);
		if (pathname === '/api' || pathname.startsWith('/api/')) {
			apiHandler(req, res);
			return;
		}
		webHandler(req, res);
	};
}
