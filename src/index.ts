import AuthSqlitePluginDefault, { PLUGIN_KEY } from './plugin';
import {
	DEFAULT_LOCALE,
	DEFAULT_LOCALE_DIR,
	LOCALES,
	availableLocales,
	createMessageCatalog,
	createTranslator,
	flattenMessages,
	loadLocaleDir,
	normalizeLocale,
	registerLocale,
	unknownMessageKeys,
} from './i18n';

export default AuthSqlitePluginDefault;
export { PLUGIN_KEY };

// i18n 扩展点：允许宿主注册自定义语言 / 从目录加载（CLI 亦复用）
export {
	DEFAULT_LOCALE,
	DEFAULT_LOCALE_DIR,
	LOCALES,
	availableLocales,
	createMessageCatalog,
	createTranslator,
	flattenMessages,
	loadLocaleDir,
	normalizeLocale,
	registerLocale,
	unknownMessageKeys,
};

export type { AuthPluginPackage } from '../types/index';
export type {
	Locale,
	MessageCatalog,
	MessageKey,
	MessageParams,
	Messages,
	RegisterLocaleOptions,
	Translator,
} from './i18n';
