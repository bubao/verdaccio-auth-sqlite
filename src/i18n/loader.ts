import { readdirSync, readFileSync } from 'node:fs';
import { basename, extname, join, resolve } from 'node:path';
import { load as loadYaml } from 'js-yaml';
import { type MessageCatalog, defaultCatalog } from './core';
import { flattenMessages } from './flatten';

/**
 * 允许加载的语言文件后缀（CJS 模块、JSON 与 YAML）。
 * 约定目录 `locales/` 下的 `<tag>.yaml|.yml` 亦走此加载器。
 */
const LOCALE_EXTENSIONS = ['.json', '.js', '.cjs', '.yaml', '.yml'];

/** 未显式配置 `locale_dir` 时的约定目录（相对 Verdaccio 进程 cwd） */
export const DEFAULT_LOCALE_DIR = 'locales';

/** 附加 cause 的 Error 包装（target=es6 下 ErrorOptions 不可用） */
function wrapError(message: string, cause: unknown): Error {
	const error = new Error(message) as Error & { cause?: unknown };
	error.cause = cause;
	return error;
}

/** 读取 CJS 语言模块（兼容 `default` 导出形态；清缓存保证重复加载为最新内容） */
function requireLocaleModule(file: string): unknown {
	const resolvedFile = require.resolve(file);
	delete require.cache[resolvedFile];
	// eslint-disable-next-line @typescript-eslint/no-require-imports
	const loaded = require(resolvedFile) as unknown;
	if (loaded && typeof loaded === 'object' && 'default' in loaded) {
		return (loaded as { default: unknown }).default;
	}
	return loaded;
}

/**
 * 从目录加载语言文件：`<tag>.json|.js|.cjs`（tag 取文件名，按文件名排序依次叠加）。
 * 对内置语言是「追加覆盖」，对新标签则创建；文件只需包含想改的键。
 *
 * 信任边界：`.js` / `.cjs` 会以 CommonJS `require` 执行——与插件会执行 Verdaccio
 * 配置里的 `auth` 段代码同级。`locale_dir` 只应指向运维自己控制的目录，不要指向
 * 用户可写路径（否则等于远程代码执行面）。
 * @param dir 语言文件目录
 * @param catalog 目标消息目录实例，缺省使用模块默认实例
 * @returns 实际加载的标签列表（按文件名排序）
 */
export function loadLocaleDir(dir: string, catalog: MessageCatalog = defaultCatalog): string[] {
	let entries;
	try {
		entries = readdirSync(dir, { withFileTypes: true });
	} catch (error) {
		throw wrapError(`cannot read locale directory ${dir}: ${(error as Error).message}`, error);
	}
	const loaded: string[] = [];
	for (const entry of [...entries].sort((a, b) => a.name.localeCompare(b.name))) {
		if (!entry.isFile()) {
			continue;
		}
		const ext = extname(entry.name).toLowerCase();
		if (!LOCALE_EXTENSIONS.includes(ext)) {
			continue;
		}
		const tag = basename(entry.name, ext);
		const file = join(dir, entry.name);
		// require 必须收绝对路径：相对 dir（默认约定目录 'locales'）经 join 会得到
		// 裸标识符（如 'locales/fr.js'），Node 按包解析而非 cwd，必然 MODULE_NOT_FOUND。
		// JSON/YAML 走 readFileSync 相对路径即可，二者基准需统一为绝对路径。
		const absFile = resolve(dir, entry.name);
		let data: unknown;
		try {
			if (ext === '.json') {
				data = JSON.parse(readFileSync(absFile, 'utf8'));
			} else if (ext === '.yaml' || ext === '.yml') {
				data = loadYaml(readFileSync(absFile, 'utf8'));
			} else {
				data = requireLocaleModule(absFile);
			}
		} catch (error) {
			throw wrapError(`cannot load locale file ${file}: ${(error as Error).message}`, error);
		}
		if (data === null || typeof data !== 'object' || Array.isArray(data)) {
			throw new Error(`locale file ${file} must export an object of message strings`);
		}
		// 支持嵌套书写：{ ui: { nav: { users: '...' } } } 等价于扁平点分键
		catalog.register(tag, flattenMessages(data), { extend: true });
		loaded.push(tag);
	}
	return loaded;
}
