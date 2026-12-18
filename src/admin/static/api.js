import { API_BASE, REGISTRY_BASE } from './config.js';
import { authHeaders, setCredentials } from './store.js';
import { t } from './i18n.js';

/**
 * 管理 API 请求：一律带 Bearer（凭证由 store 维护）。401 时清凭证并抛登录失败。
 */
export async function api(method, path, body) {
	const headers = { ...authHeaders() };
	if (body !== undefined) {
		headers['Content-Type'] = 'application/json';
	}
	const res = await fetch(API_BASE + path, {
		method,
		headers,
		body: body === undefined ? undefined : JSON.stringify(body),
	});
	const contentType = res.headers.get('content-type') || '';
	const payload = contentType.includes('application/json') ? await res.json() : await res.text();
	if (!res.ok) {
		if (res.status === 401) {
			setCredentials(null);
			throw new Error(t('ui.login.failed'));
		}
		throw new Error((payload && payload.error && payload.error.message) || `HTTP ${res.status}`);
	}
	return payload;
}

/**
 * 用标准 npm 登录端点换取宿主 token。
 *
 * 该端点对已存在账号走「校验口令 → 签发 token」，对不存在账号会退化为注册
 * （与 `npm adduser` 同语义）；因此拿到 token 后仍需通过 /api/users 确认角色，
 * 避免把误输入的用户名静默创建成普通账号。
 */
export async function loginToken(username, password) {
	const res = await fetch(`${REGISTRY_BASE}/-/user/org.couchdb.user:${encodeURIComponent(username)}`, {
		method: 'PUT',
		headers: {
			'content-type': 'application/json',
			authorization: `Basic ${btoa(`${username}:${password}`)}`,
		},
		body: JSON.stringify({ name: username, password }),
	});
	const data = await res.json().catch(() => null);
	if (!res.ok || !data || typeof data.token !== 'string' || data.token.length === 0) {
		throw new Error(t('ui.login.failed'));
	}
	return data.token;
}

export async function download(path, filename) {
	const res = await fetch(API_BASE + path, {
		headers: { ...authHeaders() },
	});
	if (!res.ok) {
		const data = await res.json().catch(() => null);
		throw new Error((data && data.error && data.error.message) || `HTTP ${res.status}`);
	}
	const blob = await res.blob();
	const url = URL.createObjectURL(blob);
	const link = document.createElement('a');
	link.href = url;
	link.download = filename;
	document.body.appendChild(link);
	link.click();
	link.remove();
	URL.revokeObjectURL(url);
}
