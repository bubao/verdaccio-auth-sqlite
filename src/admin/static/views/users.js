import { api } from '../api.js';
import { esc, table } from '../dom.js';
import { t } from '../i18n.js';

export async function render(view) {
	const users = await api('GET', '/users');
	const rows = users.map((user) => [
		esc(user.username),
		esc(user.role),
		esc(user.created_at),
		`<button data-action="reset-pwd" data-username="${esc(user.username)}">${esc(t('ui.users.reset_pwd'))}</button> ` +
			`<button data-action="set-role" data-username="${esc(user.username)}">${esc(t('ui.users.set_role'))}</button> ` +
			`<button class="danger" data-action="delete-user" data-username="${esc(user.username)}">${esc(t('ui.users.remove'))}</button>`,
	]);
	view.innerHTML =
		`<section class="card"><h2>${esc(t('ui.users.add'))}</h2>` +
		`<form data-submit="user-create" class="inline-form">` +
		`<input name="username" placeholder="${esc(t('ui.users.col_username'))}" required />` +
		`<input name="password" placeholder="${esc(t('ui.users.new_password'))}" required />` +
		`<select name="role"><option value="user">${esc(t('ui.users.role_user'))}</option>` +
		`<option value="admin">${esc(t('ui.users.role_admin'))}</option></select>` +
		`<button type="submit">${esc(t('ui.users.add'))}</button></form></section>` +
		`<section class="card"><h2>${esc(t('ui.users.title'))}</h2>` +
		(rows.length
			? table(
					[
						t('ui.users.col_username'),
						t('ui.users.col_role'),
						t('ui.users.col_created'),
						t('ui.common.actions'),
					],
					rows,
				)
			: `<p class="muted">${esc(t('ui.common.empty'))}</p>`) +
		`</section>`;
}
