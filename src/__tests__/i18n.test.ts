import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
	allMessages,
	availableLocales,
	createMessageCatalog,
	createTranslator,
	DEFAULT_LOCALE,
	DEFAULT_LOCALE_DIR,
	flattenMessages,
	interpolate,
	loadLocaleDir,
	LOCALES,
	messagesOf,
	MESSAGES,
	normalizeLocale,
	registerLocale,
	unknownMessageKeys,
	type MessageKey,
} from '../i18n';

/**
 * i18n 消息目录与翻译工具的单元测试。
 */
describe('消息目录', () => {
	test('内置两种语言，且每份文案非空、键集合对齐', () => {
		expect(LOCALES).toEqual(['zh-CN', 'en-US']);
		expect(DEFAULT_LOCALE).toBe('zh-CN');
		const zhKeys = Object.keys(MESSAGES['zh-CN']).sort();
		const enKeys = Object.keys(MESSAGES['en-US']).sort();
		expect(enKeys).toEqual(zhKeys);
		for (const tag of LOCALES) {
			for (const text of Object.values(MESSAGES[tag])) {
				expect(typeof text).toBe('string');
				expect(text.length).toBeGreaterThan(0);
			}
		}
	});

	test('help 文本包含关键章节，且与默认语言一致', () => {
		const zh = MESSAGES['zh-CN']['cli.help'];
		const en = MESSAGES['en-US']['cli.help'];
		expect(zh).toContain('用法: user:<command>');
		expect(en).toContain('Usage: user:<command>');
		expect(zh).toContain('--locale');
		expect(en).toContain('--locale');
	});
});

describe('normalizeLocale', () => {
	test.each([undefined, null, '', '   '])('空值回落默认：%p', (value) => {
		expect(normalizeLocale(value)).toBe(DEFAULT_LOCALE);
	});

	test.each(['zh', 'zh-CN', 'ZH-cn', 'zh_CN', 'zh-Hans', 'ZH_HANS'])('中文标签归一：%s', (value) => {
		expect(normalizeLocale(value)).toBe('zh-CN');
	});

	test.each(['en', 'en-US', 'EN-us', 'en_US'])('英文标签归一：%s', (value) => {
		expect(normalizeLocale(value)).toBe('en-US');
	});

	test('无法识别的标签回落默认', () => {
		expect(normalizeLocale('klingon')).toBe(DEFAULT_LOCALE);
		expect(normalizeLocale('fr-FR')).toBe(DEFAULT_LOCALE);
	});
});

describe('interpolate', () => {
	test('替换字符串与数字占位符', () => {
		expect(interpolate('@{username} 不存在', { username: 'alice' })).toBe('@alice 不存在');
		expect(interpolate('锁定 {minutes} 分钟', { minutes: 15 })).toBe('锁定 15 分钟');
	});

	test('未提供的占位符原样保留', () => {
		expect(interpolate('{a} & {b}', { a: 'x' })).toBe('x & {b}');
	});

	test('无参数时直接返回模板', () => {
		expect(interpolate('plain')).toBe('plain');
		expect(interpolate('{a}', undefined)).toBe('{a}');
	});
});

describe('createTranslator', () => {
	test('按语言输出对应文案', () => {
		expect(createTranslator('zh-CN')('error.user_exists')).toBe('用户已存在');
		expect(createTranslator('en-US')('error.user_exists')).toBe('user already exists');
	});

	test('非法或缺省语言回落默认', () => {
		expect(createTranslator('klingon')('error.generic')).toBe('出错了，请稍后重试');
		expect(createTranslator()('error.generic')).toBe('出错了，请稍后重试');
	});

	test('支持插值参数', () => {
		const t = createTranslator('zh-CN');
		expect(t('log.auth.locked_for', { username: 'alice', fails: 5, minutes: 15 })).toBe(
			'@alice 连续失败 5 次，锁定 15 分钟',
		);
	});

	test('未知键回退为键名本身', () => {
		const t = createTranslator('zh-CN');
		expect(t('missing.key' as MessageKey)).toBe('missing.key');
	});

	test('当前语言缺键时回落内置中文', () => {
		const t = createTranslator('zh-CN');
		expect(t('error.generic')).toBe('出错了，请稍后重试');
	});
});

describe('运行时语言注册（可扩展）', () => {
	test('availableLocales 含内置语言；注册后可见自定义标签', () => {
		expect(availableLocales()).toEqual(expect.arrayContaining(['zh-CN', 'en-US']));
		registerLocale('fr-FR', { 'error.generic': 'erreur, réessayez' });
		expect(availableLocales()).toContain('fr-FR');
	});

	test('默认整体替换；extend 叠加且未提及键保持不变', () => {
		registerLocale('x-replace', { 'error.generic': 'A' });
		expect(createTranslator('x-replace')('error.generic')).toBe('A');

		registerLocale('x-extend', { 'custom.key': 'B' }, { extend: true });
		expect(createTranslator('x-extend')('custom.key')).toBe('B');
		// 自定义语言只覆盖了一个键，其余键仍可从内置中文获得
		expect(createTranslator('x-extend')('error.generic')).toBe('出错了，请稍后重试');
	});

	test('已注册的自定义标签可被 normalizeLocale 精确匹配（大小写不敏感）', () => {
		registerLocale('fr-FR', { 'error.generic': 'x' });
		expect(normalizeLocale('fr-fr')).toBe('fr-FR');
	});

	test('非法注册抛错：空 tag / 非字符串值', () => {
		expect(() => registerLocale('', {})).toThrow(/tag must be/);
		expect(() => registerLocale('bad', { k: 1 as unknown as string })).toThrow(/expected string/);
	});
});

describe('messagesOf / allMessages（管理台文案下发）', () => {
	test('messagesOf 返回指定语言的深拷贝，修改不影响目录', () => {
		const zh = messagesOf('zh-CN');
		expect(zh['ui.title']).toBe('auth-sqlite 管理台');
		delete zh['ui.title'];
		expect(messagesOf('zh-CN')['ui.title']).toBe('auth-sqlite 管理台');
	});

	test('messagesOf 未识别语言回落默认；undefined 亦回落默认', () => {
		expect(messagesOf('klingon')['error.generic']).toBe('出错了，请稍后重试');
		expect(messagesOf(undefined)['error.generic']).toBe('出错了，请稍后重试');
	});

	test('allMessages 覆盖全部已注册语言，供前端离线切换', () => {
		const all = allMessages();
		expect(Object.keys(all).sort()).toEqual([...availableLocales()].sort());
		expect(all['zh-CN']['ui.nav.users']).toBe('用户');
		expect(all['en-US']['ui.nav.users']).toBe('Users');
		// 每个已注册标签都拿到独立副本
		all['zh-CN']['ui.title'] = 'changed';
		expect(allMessages()['zh-CN']['ui.title']).toBe('auth-sqlite 管理台');
	});
});

describe('createMessageCatalog（实例级目录）', () => {
	test('各实例互不影响：一处注册自定义语言不污染默认实例', () => {
		const catalog = createMessageCatalog();
		catalog.register('iso-only', { 'error.generic': 'erreur' });
		expect(catalog.tags()).toContain('iso-only');
		expect(availableLocales()).not.toContain('iso-only');
	});

	test('未传 options 整体替换；extend 叠加且保留未提及键', () => {
		const catalog = createMessageCatalog();
		catalog.register('inst', { a: '1' });
		expect(catalog.table('inst')).toEqual({ a: '1' });
		catalog.register('inst', { b: '2' }, { extend: true });
		expect(catalog.table('inst')).toEqual({ a: '1', b: '2' });
	});

	test('非法注册抛错：空 tag / 非字符串值', () => {
		const catalog = createMessageCatalog();
		expect(() => catalog.register('', {})).toThrow(/tag must be/);
		expect(() => catalog.register('bad', { k: 1 as unknown as string })).toThrow(/expected string/);
	});

	test('resolve 精确匹配自定义标签（大小写不敏感），未知回落默认', () => {
		const catalog = createMessageCatalog();
		catalog.register('fr-FR', {});
		expect(catalog.resolve('fr-fr')).toBe('fr-FR');
		expect(catalog.resolve('klingon')).toBe(DEFAULT_LOCALE);
	});

	test('all() 返回每个标签的独立副本', () => {
		const catalog = createMessageCatalog();
		const all = catalog.all();
		all['zh-CN']['ui.title'] = 'changed';
		expect(catalog.table('zh-CN')['ui.title']).toBe('auth-sqlite 管理台');
	});
});

describe('loadLocaleDir', () => {
	let dir: string;

	beforeEach(() => {
		dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-i18n-'));
	});

	afterEach(() => {
		rmSync(dir, { recursive: true, force: true });
	});

	test('加载 json 与 CJS 模块（含 default 解包），跳过子目录与不支持后缀', () => {
		mkdirSync(join(dir, 'nested'));
		writeFileSync(join(dir, 'dd.cjs'), 'module.exports = { default: { "cli.empty.groups": "(rien)" } };');
		writeFileSync(join(dir, 'fr-FR.json'), JSON.stringify({ 'error.generic': 'erreur, réessayez' }));
		writeFileSync(join(dir, 'zz.cjs'), 'module.exports = { "cli.empty.users": "(aucun)" };');
		writeFileSync(join(dir, 'ignored.txt'), 'nope');

		expect(loadLocaleDir(dir)).toEqual(['dd', 'fr-FR', 'zz']);
		expect(createTranslator('fr-FR')('error.generic')).toBe('erreur, réessayez');
		expect(createTranslator('zz')('cli.empty.users')).toBe('(aucun)');
		expect(createTranslator('dd')('cli.empty.groups')).toBe('(rien)');
		// 只覆盖了一个键，其余键仍回落内置中文
		expect(createTranslator('fr-FR')('error.user_exists')).toBe('用户已存在');
	});

	test('目录不存在抛错', () => {
		expect(() => loadLocaleDir(join(dir, 'missing'))).toThrow(/cannot read locale directory/);
	});

	test('坏 JSON / 坏模块抛错', () => {
		writeFileSync(join(dir, 'bad.json'), '{not json');
		expect(() => loadLocaleDir(dir)).toThrow(/cannot load locale file/);

		const dir2 = mkdtempSync(join(tmpdir(), 'auth-sqlite-i18n-'));
		try {
			writeFileSync(join(dir2, 'boom.cjs'), "throw new Error('boom');");
			expect(() => loadLocaleDir(dir2)).toThrow(/cannot load locale file/);
		} finally {
			rmSync(dir2, { recursive: true, force: true });
		}
	});

	test('非对象内容抛错', () => {
		writeFileSync(join(dir, 'arr.json'), '[1,2]');
		expect(() => loadLocaleDir(dir)).toThrow(/must export an object/);
	});
});

describe('flattenMessages（嵌套扁平化）', () => {
	test('嵌套对象转为点分键，与扁平写法等价', () => {
		expect(flattenMessages({ ui: { nav: { users: '用户列表' } }, 'error.generic': 'x' })).toEqual({
			'ui.nav.users': '用户列表',
			'error.generic': 'x',
		});
	});

	test('空对象返回空表', () => {
		expect(flattenMessages({})).toEqual({});
	});

	test.each([null, [], 'str', 7])('非法输入抛错：%p', (value) => {
		expect(() => flattenMessages(value)).toThrow(/must be an object/);
	});

	test('非字符串叶子抛错并指出键路径', () => {
		expect(() => flattenMessages({ ui: { count: 3 } })).toThrow(/ui\.count/);
		expect(() => flattenMessages({ list: ['a'] })).toThrow(/list/);
	});
});

describe('unknownMessageKeys（未知键校验）', () => {
	test('内置键不算未知', () => {
		expect(unknownMessageKeys(MESSAGES['zh-CN'])).toEqual([]);
	});

	test('自定义多余键按字母序返回', () => {
		expect(unknownMessageKeys({ 'error.generic': 'ok', zeta: '1', alpha: '2' })).toEqual(['alpha', 'zeta']);
	});
});

describe('loadLocaleDir：YAML 支持', () => {
	let dir: string;

	beforeEach(() => {
		dir = mkdtempSync(join(tmpdir(), 'auth-sqlite-i18n-yaml-'));
	});

	afterEach(() => {
		rmSync(dir, { recursive: true, force: true });
	});

	test('DEFAULT_LOCALE_DIR 约定目录常量为 locales', () => {
		expect(DEFAULT_LOCALE_DIR).toBe('locales');
	});

	test('加载 yaml / yml（嵌套）并叠加到内置', () => {
		writeFileSync(join(dir, 'zh-CN.yaml'), 'error:\n  generic: yaml 覆盖\nui:\n  nav:\n    users: 用户列表\n');
		writeFileSync(join(dir, 'ja.yml'), 'error.generic: エラー\n');
		expect(loadLocaleDir(dir)).toEqual(['ja', 'zh-CN']);
		expect(createTranslator('zh-CN')('error.generic')).toBe('yaml 覆盖');
		expect(createTranslator('zh-CN')('ui.nav.users')).toBe('用户列表');
		expect(createTranslator('ja')('error.generic')).toBe('エラー');
	});

	test('坏 YAML 抛错', () => {
		writeFileSync(join(dir, 'bad.yaml'), 'a: [unclosed\n');
		expect(() => loadLocaleDir(dir)).toThrow(/cannot load locale file/);
	});

	test('YAML 标量内容（非对象）抛错', () => {
		writeFileSync(join(dir, 'scalar.yml'), 'just-a-string\n');
		expect(() => loadLocaleDir(dir)).toThrow(/must export an object/);
	});
});
