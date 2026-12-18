import { API_BASE, NAV } from './config.js';
import { restoreCredentials, setCredentials, state } from './store.js';
import { t } from './i18n.js';
import { api, download, loginToken } from './api.js';
import { esc, setView, toast } from './dom.js';
import { render as renderOverview } from './views/overview.js';
import { render as renderUsers } from './views/users.js';
import { render as renderGroups } from './views/groups.js';
import { render as renderGrants } from './views/grants.js';
import { render as renderInvites } from './views/invites.js';
import { render as renderAudit } from './views/audit.js';
import { render as renderSecurity } from './views/security.js';

const VIEWS = {
	overview: renderOverview,
	users: renderUsers,
	groups: renderGroups,
	grants: renderGrants,
	invites: renderInvites,
	audit: renderAudit,
	security: renderSecurity,
};

// ---------------------------------------------------------------- 操作（事件委托）

async function run(task) {
	try {
		await task();
		renderApp();
	} catch (error) {
		toast(error instanceof Error ? error.message : String(error), true);
	}
}

const ACTIONS = {
	logout: () => {
		setCredentials(null);
		renderLogin();
	},
	'reset-pwd': (dataset) =>
		run(async () => {
			const password = window.prompt(t('ui.users.new_password'));
			if (!password) {
				return;
			}
			await api('POST', `/users/${encodeURIComponent(dataset.username)}/password`, { password });
		}),
	'set-role': (dataset) =>
		run(async () => {
			const role = window.prompt(`${t('ui.users.role_label')} (admin/user)`);
			if (!role) {
				return;
			}
			await api('POST', `/users/${encodeURIComponent(dataset.username)}/role`, { role });
		}),
	'delete-user': (dataset) =>
		run(async () => {
			if (!window.confirm(t('ui.common.confirm_delete'))) {
				return;
			}
			await api('DELETE', `/users/${encodeURIComponent(dataset.username)}`);
		}),
	'rename-group': (dataset) =>
		run(async () => {
			const name = window.prompt(t('ui.groups.new_name'));
			if (!name) {
				return;
			}
			await api('PATCH', `/groups/${encodeURIComponent(dataset.name)}`, { name });
		}),
	'delete-group': (dataset) =>
		run(async () => {
			if (!window.confirm(t('ui.common.confirm_delete'))) {
				return;
			}
			await api('DELETE', `/groups/${encodeURIComponent(dataset.name)}`);
		}),
	'add-member': (dataset) =>
		run(async () => {
			const username = window.prompt(t('ui.groups.member_username'));
			if (!username) {
				return;
			}
			await api('POST', `/groups/${encodeURIComponent(dataset.name)}/members`, { username });
		}),
	'remove-member': (dataset) =>
		run(async () => {
			await api(
				'DELETE',
				`/groups/${encodeURIComponent(dataset.name)}/members/${encodeURIComponent(dataset.username)}`,
			);
		}),
	'revoke-grant': (dataset) =>
		run(async () => {
			if (!window.confirm(t('ui.common.confirm_delete'))) {
				return;
			}
			await api('DELETE', '/grants', { package: dataset.package, target: dataset.target });
		}),
	'revoke-invite': (dataset) =>
		run(async () => {
			await api('DELETE', `/invites/${encodeURIComponent(dataset.code)}`);
		}),
	'export-json': () => run(() => download('/audit/export?format=json', 'audit.json')),
	'export-csv': () => run(() => download('/audit/export?format=csv', 'audit.csv')),
};

const SUBMITS = {
	login: async (data) => {
		state.credentials = null;
		try {
			const token = await loginToken(data.username, data.password);
			state.credentials = { username: data.username, token };
			await api('GET', '/users');
			setCredentials(state.credentials);
			// 登录成功后拉取全量文案：公开 /api/meta 只给当前语言，
			// 语言切换需要的其余语言由认证端点 /api/messages 提供
			try {
				const catalog = await api('GET', '/messages');
				state.messages = catalog;
			} catch {
				/* 保留 meta 的当前语言文案，不影响主流程 */
			}
			await renderApp();
		} catch (error) {
			state.credentials = null;
			toast(error instanceof Error ? error.message : String(error), true);
			renderLogin();
		}
	},
	'user-create': (data) =>
		run(async () => {
			await api('POST', '/users', {
				username: data.username,
				password: data.password,
				role: data.role || 'user',
			});
		}),
	'group-create': (data) =>
		run(async () => {
			await api('POST', '/groups', { name: data.name });
		}),
	grant: (data) =>
		run(async () => {
			await api('PUT', '/grants', { package: data.package, target: `${data.kind}:${data.name}` });
		}),
	'invite-create': (data) =>
		run(async () => {
			const payload = { note: data.note || undefined };
			if (data.expires_in) {
				payload.expires_in = Number(data.expires_in);
			}
			await api('POST', '/invites', payload);
		}),
	'audit-prune': (data) =>
		run(async () => {
			if (!window.confirm(t('ui.common.confirm_delete'))) {
				return;
			}
			await api('POST', '/audit/prune', { before: data.before });
		}),
};

document.addEventListener('click', (event) => {
	const btn = event.target.closest('[data-action]');
	if (!btn || !ACTIONS[btn.dataset.action]) {
		return;
	}
	ACTIONS[btn.dataset.action](btn.dataset);
});

document.addEventListener('submit', (event) => {
	const form = event.target;
	if (!form || !form.dataset || !form.dataset.submit || !SUBMITS[form.dataset.submit]) {
		return;
	}
	event.preventDefault();
	const data = {};
	new FormData(form).forEach((value, key) => {
		if (String(value).trim() !== '') {
			data[key] = value;
		}
	});
	SUBMITS[form.dataset.submit](data, form);
});

// ---------------------------------------------------------------- 外壳与启动

function renderLogin() {
	setView(
		`<div class="login-wrap"><div class="card login-card">` +
			`<h1>${esc(t('ui.title'))}</h1><p class="muted">${esc(t('ui.subtitle'))}</p>` +
			`<form data-submit="login">` +
			`<label>${esc(t('ui.login.username'))}<input name="username" autocomplete="username" required /></label>` +
			`<label>${esc(t('ui.login.password'))}<input name="password" type="password" autocomplete="current-password" required /></label>` +
			`<button type="submit">${esc(t('ui.login.submit'))}</button></form>` +
			`<p class="hint">${esc(t('ui.login.hint'))}</p>` +
			`</div></div>`,
	);
}

function renderShell() {
	const locales = state.locales;
	setView(
		`<header class="topbar"><span class="brand">${esc(t('ui.title'))}</span>` +
			`<nav>${NAV.map(
				([name, key]) =>
					`<a href="#/${name}" class="${state.page === name ? 'active' : ''}">${esc(t(key))}</a>`,
			).join('')}</nav>` +
			`<span class="spacer"></span>` +
			`<select id="lang-select">${locales
				.map(
					(tag) =>
						`<option value="${esc(tag)}"${tag === state.locale ? ' selected' : ''}>${esc(tag)}</option>`,
				)
				.join('')}</select>` +
			`<button data-action="logout">${esc(t('ui.common.logout'))}</button></header>` +
			`<main id="view"><p class="muted">${esc(t('ui.common.loading'))}</p></main>`,
	);
	const select = document.getElementById('lang-select');
	if (select) {
		select.addEventListener('change', () => {
			state.locale = select.value;
			localStorage.setItem('auth-sqlite-locale', state.locale);
			renderApp();
		});
	}
}

function currentPage() {
	const hash = window.location.hash.replace(/^#\/?/, '');
	return NAV.some(([name]) => name === hash) ? hash : 'overview';
}

async function renderApp() {
	if (!state.credentials) {
		renderLogin();
		return;
	}
	state.page = currentPage();
	renderShell();
	const view = document.getElementById('view');
	try {
		await VIEWS[state.page](view);
	} catch (error) {
		view.innerHTML = `<div class="card"><p class="error">${esc(error instanceof Error ? error.message : String(error))}</p></div>`;
	}
}

export async function boot() {
	try {
		const meta = await fetch(`${API_BASE}/meta`).then((res) => res.json());
		// 公开端点只回应当前语言文案与可用语言列表，全量目录在登录后拉取
		state.messages = { [meta.locale]: meta.messages || {} };
		state.locales = meta.locales && meta.locales.length > 0 ? meta.locales : [meta.locale];
		if (!state.locale || !state.messages[state.locale]) {
			state.locale = meta.locale || 'zh-CN';
		}
		state.credentials = restoreCredentials();
		window.addEventListener('hashchange', renderApp);
		await renderApp();
	} catch (error) {
		setView(
			`<div class="card"><p class="error">${esc(error instanceof Error ? error.message : String(error))}</p></div>`,
		);
	}
}
