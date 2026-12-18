import {
	DEFAULT_LOCALE,
	LOCALES,
	type Locale,
	type MessageParams,
	type Messages,
	type RegisterLocaleOptions,
	type Translator,
} from './types';
import { MESSAGES as ZH_MESSAGES } from './locales/zh-CN';
import { MESSAGES as EN_MESSAGES } from './locales/en-US';

export type { MessageKey } from './locales/zh-CN';

/**
 * 内置语言目录快照（语言 -> 消息表），按语言组织，便于整体查看与校验。
 */
export const MESSAGES: Record<(typeof LOCALES)[number], Messages> = {
	'zh-CN': ZH_MESSAGES,
	'en-US': EN_MESSAGES,
};

/** 内置基准键集合：全部语言共享同一组键（源码按 MessageKey 约束），未知键即不在其中 */
const BASELINE_KEYS = new Set(Object.keys(MESSAGES[DEFAULT_LOCALE]));

/**
 * 找出消息表中不属于内置基准的键（拼错的键不会生效，只会静默回落）。
 * 用于 `locale_check` 校验与 `locale:check` 命令。
 * @param messages 待检查的消息表（叠加后的最终表）
 * @returns 按字母序排列的未知键列表
 */
export function unknownMessageKeys(messages: Messages): string[] {
	return Object.keys(messages)
		.filter((key) => !BASELINE_KEYS.has(key))
		.sort();
}

/**
 * 消息目录实例：注册、查询与翻译的隔离容器。
 *
 * 插件与 CLI 各自持有独立实例，避免「一处注册自定义语言污染全局」；
 * 模块级导出函数委托给默认实例，保持既有调用方式兼容。
 */
export interface MessageCatalog {
	/** 当前已注册的全部语言标签（含内置），按字母序 */
	tags(): string[];
	/** 取指定语言的整份消息表（深拷贝，供序列化 / 前端拉取） */
	table(locale?: string | null): Messages;
	/** 全部已注册语言的消息表（locale -> 消息表 深拷贝） */
	all(): Record<string, Messages>;
	/** 注册 / 更新一种语言（默认整体替换；extend 时叠加） */
	register(tag: string, messages: Messages, options?: RegisterLocaleOptions): void;
	/** 归一化语言标签（优先精确匹配本实例已注册标签） */
	resolve(value?: string | null): Locale;
}

/** 用内置目录初始化一个独立实例（内置两份的深拷贝，并冻结防误改） */
export function createMessageCatalog(): MessageCatalog {
	const tables = new Map<string, Messages>();
	for (const [tag, table] of Object.entries(MESSAGES)) {
		tables.set(tag, Object.freeze({ ...table }));
	}
	const tags = (): string[] => [...tables.keys()].sort();
	return {
		tags,
		table(locale) {
			// resolveTag 只可能返回内置语言或本实例已注册标签，二者必然存在
			const table = tables.get(resolveTag(locale)) as Messages;
			return { ...table };
		},
		all() {
			const result: Record<string, Messages> = {};
			for (const tag of tables.keys()) {
				result[tag] = { ...(tables.get(tag) as Messages) };
			}
			return result;
		},
		register(tag, messages, options = {}) {
			if (!tag) {
				throw new Error('[auth-sqlite] registerLocale: tag must be a non-empty string');
			}
			for (const value of Object.values(messages)) {
				if (typeof value !== 'string') {
					throw new Error(`[auth-sqlite] invalid message "${tag}": expected string values`);
				}
			}
			const merged = options.extend ? { ...(tables.get(tag) ?? {}), ...messages } : { ...messages };
			tables.set(tag, Object.freeze(merged));
		},
		resolve(value) {
			return resolveTag(value);
		},
	};

	/** 先精确匹配本实例标签（大小写不敏感），再宽容识别 zh/en 变体，最后回落默认 */
	function resolveTag(value?: string | null): Locale {
		if (!value) {
			return DEFAULT_LOCALE;
		}
		const trimmed = value.trim();
		if (!trimmed) {
			return DEFAULT_LOCALE;
		}
		const lower = trimmed.toLowerCase();
		const known = tags().find((tag) => tag.toLowerCase() === lower);
		if (known) {
			return known;
		}
		if (/^zh([-_]|$)/.test(lower)) {
			return 'zh-CN';
		}
		if (/^en([-_]|$)/.test(lower)) {
			return 'en-US';
		}
		return DEFAULT_LOCALE;
	}
}

/** 默认实例：模块级便捷 API 使用（插件/CLI 建议自建实例以隔离注册副作用） */
export const defaultCatalog = createMessageCatalog();

/** 当前已注册的全部语言标签（含内置），按字母序 */
export function availableLocales(): string[] {
	return defaultCatalog.tags();
}

/**
 * 取指定语言的整份消息表（深拷贝，供序列化 / 前端拉取）。
 * 未提及的键不会补齐其他语言——调用方按需取用。
 * @param locale 语言标签（宽容解析，缺省回落默认语言）
 */
export function messagesOf(locale?: string | null): Messages {
	return defaultCatalog.table(locale);
}

/**
 * 取全部已注册语言的消息表（locale -> 消息表 深拷贝），
 * 供管理台等前端一次性拉取并离线切换语言。
 */
export function allMessages(): Record<string, Messages> {
	return defaultCatalog.all();
}

/**
 * 注册 / 更新一种语言的消息表（写入默认实例）。
 * @param tag 语言标签，如 `fr-FR`（作为 `<tag>.json` 文件名时同名加载）
 * @param messages 键值表；值必须是字符串
 * @param options.extend true 时叠加到现有文案（未提及的键保持不变）；默认整体替换
 */
export function registerLocale(tag: string, messages: Messages, options: RegisterLocaleOptions = {}): void {
	defaultCatalog.register(tag, messages, options);
}

/**
 * 归一化语言标签：先精确匹配已注册标签（大小写不敏感，支持 fr-FR 等自定义），
 * 再宽容识别 zh/en 变体；均无法识别时回落默认语言。
 */
export function normalizeLocale(value?: string | null): Locale {
	return defaultCatalog.resolve(value);
}

/** 用 params 替换模板中的 `{name}` 占位符；未知占位符原样保留 */
export function interpolate(template: string, params?: MessageParams): string {
	if (!params) {
		return template;
	}
	return template.replace(/\{([^{}]+)\}/g, (match, key: string) =>
		Object.prototype.hasOwnProperty.call(params, key) ? String(params[key]) : match,
	);
}

/**
 * 创建绑定指定语言的翻译函数。
 * 查找顺序：当前语言 -> 内置默认语言（zh-CN）-> 键名本身（避免静默丢文案）。
 * @param locale 语言标签（宽容解析，缺省回落默认语言）
 * @param catalog 消息目录实例，缺省使用模块默认实例
 */
export function createTranslator(locale?: string | null, catalog: MessageCatalog = defaultCatalog): Translator {
	const resolved = catalog.resolve(locale);
	// 快照当前语言与默认语言两份表：翻译函数创建后不再随注册变化
	const local = catalog.table(resolved);
	const fallback = resolved === DEFAULT_LOCALE ? local : catalog.table(DEFAULT_LOCALE);
	return (key, params) => {
		const template = local[key] ?? fallback[key];
		return template === undefined ? key : interpolate(template, params);
	};
}
