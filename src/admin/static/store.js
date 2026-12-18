/**
 * 全局状态与凭证存储。
 *
 * 凭证只存 sessionStorage：刷新页面需重新登录，不落到 localStorage。
 */
export const state = {
	locale: localStorage.getItem('auth-sqlite-locale') || '',
	messages: {},
	locales: [],
	credentials: null,
	page: 'overview',
};

export function setCredentials(credentials) {
	state.credentials = credentials;
	if (credentials) {
		sessionStorage.setItem('auth-sqlite-admin', JSON.stringify(credentials));
	} else {
		sessionStorage.removeItem('auth-sqlite-admin');
	}
}

export function restoreCredentials() {
	try {
		const raw = sessionStorage.getItem('auth-sqlite-admin');
		return raw ? JSON.parse(raw) : null;
	} catch {
		return null;
	}
}

export function authHeaders() {
	return state.credentials && state.credentials.token ? { Authorization: `Bearer ${state.credentials.token}` } : {};
}
