import { NAV } from '../config.js';
import { api } from '../api.js';
import { esc, statCard } from '../dom.js';
import { t } from '../i18n.js';

export async function render(view) {
	const [security, invites] = await Promise.all([api('GET', '/security'), api('GET', '/invites')]);
	view.innerHTML =
		`<section class="card"><h2>${esc(t('ui.overview.title'))}</h2><div class="stats">` +
		statCard(t('ui.overview.stat_users'), security.users) +
		statCard(t('ui.overview.stat_admins'), security.admins) +
		statCard(t('ui.overview.stat_locked'), security.locked.length) +
		statCard(t('ui.overview.stat_invites'), invites.length) +
		`</div></section>` +
		`<section class="card"><h2>${esc(t('ui.overview.quick_links'))}</h2><div class="links">` +
		NAV.filter(([name]) => name !== 'overview')
			.map(([name, key]) => `<a class="btn" href="#/${name}">${esc(t(key))}</a>`)
			.join('') +
		`</div></section>` +
		`<section class="card"><p class="muted">${esc(t('ui.overview.registry_info'))}</p></section>`;
}
