import { existsSync } from 'node:fs';
import type { AuthSqliteConfig, CustomConfig, PluginInitConfig } from '../types/index';
import type { PackageDefaultPolicy } from './db/types';
import { DEFAULT_PBKDF2_ITERATIONS, type PasswordPolicy } from './password';
import {
	createMessageCatalog,
	createTranslator,
	DEFAULT_LOCALE_DIR,
	flattenMessages,
	loadLocaleDir,
	unknownMessageKeys,
	type Locale,
	type MessageCatalog,
	type Messages,
	type Translator,
} from './i18n';
import { PLUGIN_KEY } from './constants';

/** 归一化后的插件配置（默认值已应用，供插件构造与各回调服务使用） */
export interface ResolvedPluginConfig {
	url: string;
	passwordSecret: string;
	passwordIterations: number;
	allowRegistration: boolean;
	maxLoginFailures: number;
	lockoutMinutes: number;
	auditEnabled: boolean;
	passwordPolicy: PasswordPolicy;
	passwordMaxAgeDays: number;
	/** 未命中任何包授权登记时的默认策略：allow（缺省）或 deny */
	defaultPolicy: PackageDefaultPolicy;
	middlewareEnabled: boolean;
}

export interface PluginContext {
	/** 与 locale 绑定的翻译函数 */
	t: Translator;
	/** 归一化后的界面语言 */
	locale: Locale;
	/** 本插件实例独立的消息目录（locale_dir / messages 加载结果，供管理台拉取文案） */
	catalog: MessageCatalog;
	/** locale_check 发现的未知键告警文本（级别为 warn 时非空；error 直接抛错） */
	localeWarnings: string[];
	config: ResolvedPluginConfig;
}

/**
 * 解析插件配置并准备翻译器：
 * - `locale_dir`（缺省约定目录 `locales/`）先加载自定义目录（可新增语言或覆盖文案），再由 `locale` 选择；
 * - 内联 `messages` 最后叠加（优先级最高）；`locale_check=warn/error` 校验未知键。
 * - 非法/缺省时回落默认语言（normalizeLocale 内部处理）。
 *
 * 配置来源兼容两种宿主形态：Verdaccio 6 会把全量配置合并进第一参数
 * （legacyMergeConfigs），Verdaccio 7 只把插件自身子段传给第一参数；两种版本
 * 的第二参数 `options.config` 都携带全量配置，因此优先使用它，第一参数兜底。
 * @throws 缺少 "auth.auth-sqlite.url" 或 locale_dir 无法读取/内容非法时抛出 Error
 */
export function createPluginContext(config: PluginInitConfig, optionsConfig?: CustomConfig): PluginContext {
	const full = (optionsConfig ?? config) as Partial<CustomConfig>;
	const rawConfig = resolveRawPluginConfig(full, config);
	// 实例级目录：注册只作用于本插件，避免多实例 / CLI 互相污染
	const catalog = createMessageCatalog();
	let t = createTranslator(rawConfig?.locale, catalog);
	// 约定目录 locales/（相对进程 cwd）存在即加载；显式 locale_dir 缺失则报错
	const localeDir = rawConfig?.locale_dir ?? DEFAULT_LOCALE_DIR;
	if (rawConfig?.locale_dir !== undefined || existsSync(localeDir)) {
		try {
			loadLocaleDir(localeDir, catalog);
		} catch (error) {
			const wrapped = new Error(
				t('error.locale_dir_invalid', {
					dir: localeDir,
					cause: (error as Error).message,
				}),
			) as Error & { cause?: unknown };
			wrapped.cause = error;
			throw wrapped;
		}
	}
	// 目录加载后刷新翻译器，保证后续错误文案同样走自定义语言
	t = createTranslator(rawConfig?.locale, catalog);
	const locale = catalog.resolve(rawConfig?.locale);
	// 内联 messages：叠加在内置与 locale_dir 之上，优先级最高
	if (rawConfig?.messages !== undefined) {
		let inline: Messages;
		try {
			inline = flattenMessages(rawConfig.messages);
		} catch (error) {
			const wrapped = new Error(t('error.messages_invalid', { cause: (error as Error).message })) as Error & {
				cause?: unknown;
			};
			wrapped.cause = error;
			throw wrapped;
		}
		if (Object.keys(inline).length > 0) {
			catalog.register(locale, inline, { extend: true });
			t = createTranslator(rawConfig.locale, catalog);
		}
	}
	const localeWarnings = collectLocaleWarnings(rawConfig?.locale_check, catalog, locale, t);
	const authConfig = resolveAuthConfig(rawConfig, t);
	// middlewares 段与 auth 段同在全量配置中（v6 合并进插件参数，v7 经 options.config 传入），
	// 关闭开关只影响管理 API 挂载，不影响认证本身。
	// 自有键 auth.auth-sqlite.middleware_enabled 优先，未配置时回落 middlewares 段（缺省 true）。
	// full 在此处必非空：resolveRawPluginConfig 对缺失配置的调用已在上面抛错，
	// 因此无需可选链（保留可选链只会产生永不命中的分支、破坏 100% 分支覆盖门禁）。
	const middlewareConfig = full.middlewares ? full.middlewares[PLUGIN_KEY] : undefined;
	const middlewareEnabled =
		authConfig.middleware_enabled !== undefined
			? authConfig.middleware_enabled === true
			: !middlewareConfig || middlewareConfig.enabled !== false;
	return {
		t,
		locale,
		catalog,
		localeWarnings,
		config: {
			url: authConfig.url,
			passwordSecret: authConfig.password_secret ?? '',
			passwordIterations: normalizeIterations(authConfig.password_iterations),
			allowRegistration: authConfig.allow_registration ?? true,
			maxLoginFailures: normalizeInteger(authConfig.max_login_failures, 5),
			lockoutMinutes: normalizeInteger(authConfig.lockout_minutes, 15),
			auditEnabled: authConfig.audit_enabled ?? true,
			passwordPolicy: normalizePasswordPolicy(authConfig.password_policy),
			passwordMaxAgeDays: normalizeInteger(authConfig.password_max_age_days, 0),
			// 仅 'deny' 生效，其余（含缺省）按 allow，保持向后兼容
			defaultPolicy: authConfig.default_policy === 'deny' ? 'deny' : 'allow',
			middlewareEnabled,
		},
	};
}

/** 迭代数上限：防止误配成天文数字把每次登录变成分钟级 CPU 消耗（自 DoS） */
const MAX_PBKDF2_ITERATIONS = 1_000_000;

/**
 * 数值配置归一化：接受数字或可解析的数字字符串，非有限值回落 fallback。
 *
 * 必须做这层转换：YAML 里 `lockout_minutes: "15"`（带引号）会原样透传成字符串，
 * 下游 `fails >= NaN` 恒 false / `now + NaN` 让锁定与过期策略静默失效。
 */
function normalizeNumeric(value: unknown, fallback: number): number {
	const numeric =
		typeof value === 'number' ? value : typeof value === 'string' && value.trim() !== '' ? Number(value) : NaN;
	return Number.isFinite(numeric) ? numeric : fallback;
}

/** 归一化为不小于 min 的整数；非法值回落 fallback */
function normalizeInteger(value: unknown, fallback: number, min = 0): number {
	const numeric = normalizeNumeric(value, NaN);
	if (!Number.isFinite(numeric)) {
		return fallback;
	}
	return Math.max(min, Math.trunc(numeric));
}

/** 归一化 PBKDF2 迭代数：非法值（非正整数 / 非有限值）回落默认 10000，超上限则钳制 */
function normalizeIterations(value: unknown): number {
	const numeric = normalizeNumeric(value, NaN);
	if (!Number.isFinite(numeric) || numeric <= 0) {
		return DEFAULT_PBKDF2_ITERATIONS;
	}
	return Math.min(Math.trunc(numeric), MAX_PBKDF2_ITERATIONS);
}

/** 归一化 locale_check：仅 `warn` / `error` 生效，其余（含缺省）按 `off` */
function normalizeLocaleCheck(value: unknown): 'off' | 'warn' | 'error' {
	if (value === 'warn') {
		return 'warn';
	}
	return value === 'error' ? 'error' : 'off';
}

/**
 * 校验选中语言的最终消息表：未知键（不在内置基准中）在 warn 级别记为告警、
 * error 级别直接抛错。内置语言叠加后不会缺键，故只检查「多写的键」。
 */
function collectLocaleWarnings(check: unknown, catalog: MessageCatalog, locale: Locale, t: Translator): string[] {
	const level = normalizeLocaleCheck(check);
	if (level === 'off') {
		return [];
	}
	const unknown = unknownMessageKeys(catalog.table(locale));
	if (unknown.length === 0) {
		return [];
	}
	const text = t('error.locale_unknown_keys', { keys: unknown.join(', ') });
	if (level === 'error') {
		throw new Error(text);
	}
	return [text];
}

/**
 * 从全量配置中提取本插件的 auth 段配置；全量配置缺失（测试或直连调用只给第一参数）时，
 * 回退把第一参数本身视为插件配置（其形态即 `auth.auth-sqlite` 子段）。
 */
function resolveRawPluginConfig(
	full: Partial<CustomConfig> | undefined,
	first: PluginInitConfig,
): AuthSqliteConfig | undefined {
	const fromFull = full?.auth?.[PLUGIN_KEY];
	if (fromFull) {
		return fromFull;
	}
	const candidate = first as AuthSqliteConfig;
	if (candidate && typeof candidate.url === 'string') {
		return candidate;
	}
	return undefined;
}

/**
 * 校验解析出的本插件配置。
 * @throws 缺少 "auth.auth-sqlite.url" 配置时抛出 Error
 */
function resolveAuthConfig(authConfig: AuthSqliteConfig | undefined, t: Translator): AuthSqliteConfig {
	if (!authConfig || typeof authConfig.url !== 'string' || authConfig.url.length === 0) {
		throw new Error(t('error.config_missing'));
	}
	return authConfig;
}

/**
 * 配置中的 password_policy 使用 snake_case（与 yaml 风格一致），
 * 归一化为 camelCase 后交给校验函数。未配置的项不参与校验。
 */
function normalizePasswordPolicy(policy: AuthSqliteConfig['password_policy']): PasswordPolicy {
	const normalized: PasswordPolicy = {};
	if (policy?.min_length !== undefined) {
		normalized.minLength = policy.min_length;
	}
	if (policy?.require_mixed_case !== undefined) {
		normalized.requireMixedCase = policy.require_mixed_case;
	}
	if (policy?.require_number !== undefined) {
		normalized.requireNumber = policy.require_number;
	}
	return normalized;
}
