/**
 * i18n 公共类型与常量。
 *
 * 消息数据按语言存放在 `locales/`（每种语言一个目录、按领域分文件），
 * 运行时引擎（目录、注册、翻译）在 `core.ts`，语言文件加载在 `loader.ts`。
 */

/** 语言标签：内置 zh-CN / en-US，自定义标签经 registerLocale()/loadLocaleDir() 注册 */
export type Locale = string;

/** 未显式配置时的默认语言 */
export const DEFAULT_LOCALE = 'zh-CN';

/** 内置语言标签（自定义语言由 registerLocale/loadLocaleDir 追加） */
export const LOCALES = ['zh-CN', 'en-US'] as const;

/** 插值参数（值为字符串或数字） */
export type MessageParams = Record<string, string | number>;

/** 单份语言的键值表（键即消息名，如 `error.generic`） */
export type Messages = Record<string, string>;

export interface RegisterLocaleOptions {
	/** true：在现有文案上叠加；false（默认）：整体替换该语言的全部文案 */
	extend?: boolean;
}

/** 翻译函数：当前语言缺键时回落内置默认语言，最终回退键名本身 */
export type Translator = (key: string, params?: MessageParams) => string;
