import { api } from '../api.js';
import { esc, fmtTime, table } from '../dom.js';
import { t } from '../i18n.js';

export async function render(view) {
	const invites = await api('GET', '/invites');
	const rows = invites.map((invite) => [
		esc(invite.code),
		esc(invite.note ?? ''),
		esc(fmtTime(invite.expires_at)),
		invite.used_at ? esc(fmtTime(invite.used_at)) : '-',
		`<button class="danger" data-action="revoke-invite" data-code="${esc(invite.code)}">${esc(t('ui.invites.revoke'))}</button>`,
	]);
	view.innerHTML =
		`<section class="card"><h2>${esc(t('ui.invites.create'))}</h2>` +
		`<form data-submit="invite-create" class="inline-form">` +
		`<input name="note" placeholder="${esc(t('ui.invites.note'))}" />` +
		`<input name="expires_in" placeholder="${esc(t('ui.invites.expires_days'))}" />` +
		`<button type="submit">${esc(t('ui.invites.create'))}</button></form></section>` +
		`<section class="card"><h2>${esc(t('ui.invites.title'))}</h2>` +
		(rows.length
			? table(
					[
						t('ui.invites.col_code'),
						t('ui.invites.col_note'),
						t('ui.invites.col_expires'),
						t('ui.invites.col_used'),
						t('ui.common.actions'),
					],
					rows,
				)
			: `<p class="muted">${esc(t('ui.common.empty'))}</p>`) +
		`</section>`;
}
