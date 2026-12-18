import { api } from '../api.js';
import { esc, fmtTime, table } from '../dom.js';
import { t } from '../i18n.js';

export async function render(view) {
	const security = await api('GET', '/security');
	const rows = security.locked.map((row) => [esc(row.username), esc(row.fails), esc(fmtTime(row.locked_until))]);
	view.innerHTML =
		`<section class="card"><h2>${esc(t('ui.security.title'))}</h2>` +
		`<p class="muted">${esc(t('ui.overview.stat_users'))}: ${esc(security.users)} · ` +
		`${esc(t('ui.overview.stat_admins'))}: ${esc(security.admins)}</p>` +
		(rows.length
			? table(
					[t('ui.security.col_username'), t('ui.security.col_fails'), t('ui.security.col_locked_until')],
					rows,
				)
			: `<p class="muted">${esc(t('ui.security.empty'))}</p>`) +
		`</section>`;
}
