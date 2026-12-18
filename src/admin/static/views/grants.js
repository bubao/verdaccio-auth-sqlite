import { api } from '../api.js';
import { esc, table } from '../dom.js';
import { t } from '../i18n.js';

export async function render(view) {
	const grants = await api('GET', '/grants');
	const rows = grants.map((grant) => [
		esc(grant.package),
		esc(grant.username ? `user:${grant.username}` : `group:${grant.group ?? ''}`),
		`<button class="danger" data-action="revoke-grant" data-package="${esc(grant.package)}" ` +
			`data-target="${esc(grant.username ? `user:${grant.username}` : `group:${grant.group ?? ''}`)}">${esc(t('ui.grants.revoke'))}</button>`,
	]);
	view.innerHTML =
		`<section class="card"><h2>${esc(t('ui.grants.grant'))}</h2>` +
		`<form data-submit="grant" class="inline-form">` +
		`<input name="package" placeholder="${esc(t('ui.grants.package'))}" required />` +
		`<select name="kind"><option value="user">${esc(t('ui.grants.target_user'))}</option>` +
		`<option value="group">${esc(t('ui.grants.target_group'))}</option></select>` +
		`<input name="name" placeholder="${esc(t('ui.users.col_username'))}" required />` +
		`<button type="submit">${esc(t('ui.grants.grant'))}</button></form></section>` +
		`<section class="card"><h2>${esc(t('ui.grants.title'))}</h2>` +
		(rows.length
			? table([t('ui.grants.col_package'), t('ui.grants.col_target'), t('ui.common.actions')], rows)
			: `<p class="muted">${esc(t('ui.common.empty'))}</p>`) +
		`</section>`;
}
