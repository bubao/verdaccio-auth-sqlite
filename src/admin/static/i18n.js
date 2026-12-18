import { state } from './store.js';

/**
 * 文案查找：当前语言缺失时回退 zh-CN，再缺失则返回 key 本身。
 */
export function t(key, params) {
	const table = state.messages[state.locale] || {};
	let template = table[key];
	if (template === undefined) {
		template = (state.messages['zh-CN'] || {})[key];
	}
	if (template === undefined) {
		return key;
	}
	if (!params) {
		return template;
	}
	return template.replace(/\{([^{}]+)\}/g, (match, name) =>
		Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match,
	);
}
