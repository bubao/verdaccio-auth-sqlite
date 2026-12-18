#!/usr/bin/env node
/**
 * 语言目录工具：导出某语言当前生效的全部文案，或校验自定义语言目录。
 *
 *   pnpm locale:dump [--locale zh-CN] [--locale-dir <dir>] [--out <file>]
 *   pnpm locale:check <dir> [--strict]
 *
 * dump：把「内置 + locale_dir 叠加后」的消息表导出为扁平 JSON（键按字母序），
 *       可直接当作编辑模板；--out 写文件并打印摘要，否则 JSON 打到 stdout。
 * check：逐个标签报告未知键（不在内置基准中、永远不会生效的拼写错误）与缺键数
 *       （未翻译时将回落中文）；存在未知键退出码 1；--strict 时缺键也算失败。
 *
 * 与插件一致使用 lib/ 编译产物；产物缺失时提示先构建。
 */
import { existsSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

let createMessageCatalog;
let createTranslator;
let loadLocaleDir;
let unknownMessageKeys;
let MESSAGES;
let DEFAULT_LOCALE_DIR;
try {
	({ createMessageCatalog, createTranslator, loadLocaleDir, unknownMessageKeys, MESSAGES, DEFAULT_LOCALE_DIR } =
		await import('../lib/src/i18n/index.js'));
} catch (error) {
	process.stderr.write(`无法加载 lib/src/i18n（请先运行 pnpm build）：${error.message}\n`);
	process.exit(1);
}

/** kebab-case 选项名转 camelCase 键名（--locale-dir -> localeDir） */
function toCamel(name) {
	return name.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
}

function parseArgs(argv, valueOptions) {
	const options = { positional: [] };
	for (let i = 0; i < argv.length; i++) {
		const arg = argv[i];
		if (valueOptions.includes(arg)) {
			options[toCamel(arg.slice(2))] = argv[++i];
		} else if (arg === '--strict') {
			options.strict = true;
		} else if (arg === '--help' || arg === '-h') {
			options.help = true;
		} else if (arg.startsWith('--')) {
			throw new Error(`unknown option: ${arg}`);
		} else {
			options.positional.push(arg);
		}
	}
	return options;
}

/** 按环境变量初始化翻译器（与 users.mjs 口径一致：AUTH_SQLITE_LOCALE > zh-CN） */
function createCliTranslator() {
	const catalog = createMessageCatalog();
	const t = createTranslator(process.env.AUTH_SQLITE_LOCALE, catalog);
	return { catalog, t };
}

function cmdDump(options, t) {
	let catalog = createMessageCatalog();
	const localeDir = options.localeDir ?? process.env.AUTH_SQLITE_LOCALE_DIR ?? DEFAULT_LOCALE_DIR;
	if (options.localeDir || process.env.AUTH_SQLITE_LOCALE_DIR || existsSync(localeDir)) {
		try {
			loadLocaleDir(localeDir, catalog);
		} catch (error) {
			process.stderr.write(`${t('error.locale_dir_invalid', { dir: localeDir, cause: error.message })}\n`);
			process.exitCode = 1;
			return;
		}
	}
	const tag = catalog.resolve(options.locale ?? process.env.AUTH_SQLITE_LOCALE);
	const table = catalog.table(tag);
	const sorted = {};
	for (const key of Object.keys(table).sort()) {
		sorted[key] = table[key];
	}
	const json = `${JSON.stringify(sorted, null, '\t')}\n`;
	if (options.out) {
		const target = resolve(options.out);
		writeFileSync(target, json);
		process.stdout.write(`${t('cli.info.locale_dump_ok', { count: Object.keys(table).length, path: target })}\n`);
		return;
	}
	process.stdout.write(json);
}

function cmdCheck(dir, strict, t) {
	let tags;
	try {
		const { catalog } = createCliTranslator();
		tags = loadLocaleDir(dir, catalog);
		return reportCheck(catalog, tags, strict, t);
	} catch (error) {
		process.stderr.write(`${t('error.locale_dir_invalid', { dir, cause: error.message })}\n`);
		process.exitCode = 1;
	}
}

/** 逐标签汇总未知键 / 缺键并给出退出码 */
function reportCheck(catalog, tags, strict, t) {
	const baseline = Object.keys(MESSAGES['zh-CN']);
	let unknownTotal = 0;
	let missingTotal = 0;
	for (const tag of tags) {
		const table = catalog.table(tag);
		const unknown = unknownMessageKeys(table);
		const missing = baseline.filter((key) => !(key in table)).length;
		unknownTotal += unknown.length;
		missingTotal += missing;
		if (missing > 0) {
			process.stdout.write(`${t('cli.info.locale_missing_keys', { tag, count: missing })}\n`);
		}
		if (unknown.length > 0) {
			process.stdout.write(
				`${t('cli.error.locale_check_fail', { count: unknown.length, keys: unknown.join(', ') })}\n`,
			);
		}
	}
	if (unknownTotal === 0 && !(strict && missingTotal > 0)) {
		process.stdout.write(`${t('cli.info.locale_check_ok', { count: tags.length })}\n`);
		return;
	}
	if (unknownTotal === 0) {
		process.stdout.write(`${t('cli.error.locale_check_incomplete', { count: missingTotal })}\n`);
	}
	process.exitCode = 1;
}

function main() {
	const argv = process.argv.slice(2);
	const command = argv[0];
	const { t } = createCliTranslator();
	try {
		if (command === 'dump') {
			cmdDump(parseArgs(argv.slice(1), ['--locale', '--locale-dir', '--out']), t);
			return;
		}
		if (command === 'check') {
			const options = parseArgs(argv.slice(1), []);
			if (!options.positional[0]) {
				process.stderr.write(`${t('cli.error.usage_locale_check')}\n`);
				process.exitCode = 1;
				return;
			}
			cmdCheck(options.positional[0], options.strict === true, t);
			return;
		}
		process.stderr.write(`${t('cli.error.usage_locale_dump')}\n${t('cli.error.usage_locale_check')}\n`);
		process.exitCode = 1;
	} catch (error) {
		process.stderr.write(`${error.message}\n`);
		process.exitCode = 1;
	}
}

main();
