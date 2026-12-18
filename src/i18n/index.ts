/**
 * 轻量国际化（i18n）消息目录。
 *
 * - `locales/`：语言数据，每种语言一组按领域拆分的文件（core / cli / ui）+ 帮助全文；
 * - `core.ts`：运行时引擎（目录、注册、翻译、插值）；
 * - `loader.ts`：从目录加载 `<tag>.json|.js|.cjs` 语言文件。
 *
 * 内置 zh-CN / en-US；插件用 `auth.auth-sqlite.locale_dir` 指定目录，
 * CLI 用 `--locale-dir` / `AUTH_SQLITE_LOCALE_DIR`；语言选择为
 * `--locale` > `AUTH_SQLITE_LOCALE` > 配置的 `locale` > 默认 `zh-CN`。
 */

export { DEFAULT_LOCALE, LOCALES } from './types';
export type { Locale, MessageParams, Messages, RegisterLocaleOptions, Translator } from './types';
export type { MessageKey } from './locales/zh-CN';
export {
	MESSAGES,
	allMessages,
	availableLocales,
	createMessageCatalog,
	createTranslator,
	interpolate,
	messagesOf,
	normalizeLocale,
	registerLocale,
	unknownMessageKeys,
} from './core';
export type { MessageCatalog } from './core';
export { loadLocaleDir, DEFAULT_LOCALE_DIR } from './loader';
export { flattenMessages } from './flatten';
