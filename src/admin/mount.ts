import type { Logger } from '@verdaccio/types';
import type { SqliteStore } from '../db';
import type { PasswordPolicy } from '../password';
import { type MessageCatalog, type Translator } from '../i18n';
import { PLUGIN_KEY } from '../constants';
import { ADMIN_MOUNT_PATH, createAdminRouter, toExpressMiddleware, type AdminRouterDeps } from './router';
import { createAdminMountMiddleware } from './web';

/** 挂载管理 REST API 所需的依赖（messages 由挂载层统一取全量文案） */
export interface AdminApiOptions {
	store: SqliteStore;
	logger: Logger;
	t: Translator;
	passwordSecret: string;
	passwordIterations: number;
	maxLoginFailures: number;
	lockoutMinutes: number;
	passwordMaxAgeDays: number;
	passwordPolicy: PasswordPolicy;
	allowRegistration: boolean;
	locale: string;
	/** 插件实例级消息目录（含 locale_dir 的自定义文案） */
	catalog: MessageCatalog;
	/** 对应配置 middlewares.auth-sqlite.enabled，false 时完全不挂载 */
	enabled: boolean;
	audit: AdminRouterDeps['audit'];
}

/**
 * 把管理 REST API 与管理台前端一起挂到 Verdaccio Express 应用的 `/admin-sqlite` 下。
 *
 * 数据层复用插件实例的 {@link SqliteStore}；`/api/*` 为 REST API，其余路径由
 * `static/` 提供控制台页面（不占用 Verdaccio theme 槽位）。与 Verdaccio web/API
 * 路由无冲突。
 * @returns 是否实际挂载
 */
export function registerAdminApi(
	app: { use: (path: string, handler: unknown) => unknown },
	options: AdminApiOptions,
): boolean {
	if (!options.enabled) {
		options.logger.info(`[${PLUGIN_KEY}] ${options.t('log.admin.disabled')}`);
		return false;
	}
	const router = createAdminRouter({
		store: options.store,
		logger: options.logger,
		t: options.t,
		passwordSecret: options.passwordSecret,
		passwordIterations: options.passwordIterations,
		maxLoginFailures: options.maxLoginFailures,
		lockoutMinutes: options.lockoutMinutes,
		passwordMaxAgeDays: options.passwordMaxAgeDays,
		passwordPolicy: options.passwordPolicy,
		allowRegistration: options.allowRegistration,
		locale: options.locale,
		messages: options.catalog.table(options.locale),
		catalog: options.catalog.all(),
		locales: options.catalog.tags(),
		audit: options.audit,
	});
	app.use(ADMIN_MOUNT_PATH, createAdminMountMiddleware(toExpressMiddleware((req) => router.handle(req))));
	options.logger.info(`[${PLUGIN_KEY}] ${options.t('log.admin.mounted')}`);
	return true;
}
