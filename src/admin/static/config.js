/**
 * 运行时配置与导航表。
 *
 * 管理台由插件中间件挂在 `<url_prefix>/admin-sqlite/` 下（不占用 theme 槽位）。
 * url_prefix 优先取 Verdaccio web 模板注入的 window.__VERDACCIO_BASENAME_UI_OPTIONS
 * （兼容旧 theme 模式），否则从 location.pathname 推导；管理 API 与 npm 登录端点
 * 共用同一基路径（url_prefix 同时作用于两者）。
 */
const options = window.__VERDACCIO_BASENAME_UI_OPTIONS || {};

function resolveUrlPrefix() {
	const injected = String(options.url_prefix || '').replace(/\/+$/, '');
	if (injected) {
		return injected;
	}
	const matched = /^(.*)\/admin-sqlite\/?$/i.exec(window.location.pathname);
	return matched ? matched[1].replace(/\/+$/, '') : '';
}

const urlPrefix = resolveUrlPrefix();

export const API_BASE = `${urlPrefix}/admin-sqlite/api`;
export const REGISTRY_BASE = API_BASE.replace(/\/admin-sqlite\/api$/, '');

export const NAV = [
	['overview', 'ui.nav.overview'],
	['users', 'ui.nav.users'],
	['groups', 'ui.nav.groups'],
	['grants', 'ui.nav.grants'],
	['invites', 'ui.nav.invites'],
	['audit', 'ui.nav.audit'],
	['security', 'ui.nav.security'],
];
