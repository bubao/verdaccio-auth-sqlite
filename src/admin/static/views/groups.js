import { api } from '../api.js';
import { esc, table } from '../dom.js';
import { t } from '../i18n.js';

export async function render(view) {
	const groups = await api('GET', '/groups');
	const rows = groups.map((group) => {
		const members = (group.members || [])
			.map(
				(name) =>
					`<span class="muted">${esc(name)} <button class="linkish" data-action="remove-member" ` +
					`data-name="${esc(group.name)}" data-username="${esc(name)}" title="${esc(t('ui.groups.remove_member'))}">×</button></span>`,
			)
			.join(' ');
		return [
			esc(group.name),
			members || `<span class="muted">-</span>`,
			`<button data-action="add-member" data-name="${esc(group.name)}">${esc(t('ui.groups.add_member'))}</button> ` +
				`<button data-action="rename-group" data-name="${esc(group.name)}">${esc(t('ui.groups.rename'))}</button> ` +
				`<button class="danger" data-action="delete-group" data-name="${esc(group.name)}">${esc(t('ui.groups.remove'))}</button>`,
		];
	});
	view.innerHTML =
		`<section class="card"><h2>${esc(t('ui.groups.add'))}</h2>` +
		`<form data-submit="group-create" class="inline-form">` +
		`<input name="name" placeholder="${esc(t('ui.groups.col_name'))}" required />` +
		`<button type="submit">${esc(t('ui.groups.add'))}</button></form></section>` +
		`<section class="card"><h2>${esc(t('ui.groups.title'))}</h2>` +
		(rows.length
			? table([t('ui.groups.col_name'), t('ui.groups.col_members'), t('ui.common.actions')], rows)
			: `<p class="muted">${esc(t('ui.common.empty'))}</p>`) +
		`</section>`;
}
