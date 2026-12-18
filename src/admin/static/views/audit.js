import { api } from '../api.js';
import { esc, table } from '../dom.js';
import { t } from '../i18n.js';

export async function render(view) {
	const events = await api('GET', '/audit?limit=50');
	const rows = events.map((event) => [
		esc(event.event),
		esc(event.username ?? ''),
		esc(event.package ?? ''),
		esc(event.created_at),
	]);
	view.innerHTML =
		`<section class="card"><h2>${esc(t('ui.audit.prune'))}</h2>` +
		`<form data-submit="audit-prune" class="inline-form">` +
		`<input name="before" placeholder="${esc(t('ui.audit.before'))}" required />` +
		`<button type="submit" class="danger">${esc(t('ui.audit.prune'))}</button>` +
		`<button type="button" data-action="export-json">${esc(t('ui.audit.export'))} JSON</button>` +
		`<button type="button" data-action="export-csv">${esc(t('ui.audit.export'))} CSV</button>` +
		`</form><p class="hint">${esc(t('ui.audit.limit'))}: 50</p></section>` +
		`<section class="card"><h2>${esc(t('ui.audit.title'))}</h2>` +
		(rows.length
			? table(
					[
						t('ui.audit.col_event'),
						t('ui.audit.col_username'),
						t('ui.audit.col_package'),
						t('ui.audit.col_created'),
					],
					rows,
				)
			: `<p class="muted">${esc(t('ui.common.empty'))}</p>`) +
		`</section>`;
}
