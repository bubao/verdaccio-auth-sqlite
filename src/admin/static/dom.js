/**
 * DOM 与展示工具：转义、视图容器、toast、表格与时间格式化。
 */

export function esc(value) {
	return String(value === null || value === undefined ? '' : value).replace(
		/[&<>"']/g,
		(char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char],
	);
}

export function root() {
	return document.getElementById('root');
}

export function setView(html) {
	root().innerHTML = html;
}

export function toast(message, isError) {
	const el = document.createElement('div');
	el.className = isError ? 'toast error' : 'toast';
	el.textContent = message;
	document.body.appendChild(el);
	window.setTimeout(() => el.remove(), 5000);
}

export function table(headers, rowsHtml) {
	return (
		`<table><thead><tr>${headers.map((h) => `<th>${esc(h)}</th>`).join('')}</tr></thead>` +
		`<tbody>${rowsHtml.map((row) => `<tr>${row.map((cell) => `<td>${cell}</td>`).join('')}</tr>`).join('')}</tbody></table>`
	);
}

export function fmtTime(value) {
	if (value === null || value === undefined || value === '') {
		return '-';
	}
	const parsed = new Date(typeof value === 'number' ? value : String(value));
	return Number.isNaN(parsed.getTime()) ? esc(value) : parsed.toLocaleString();
}

export function statCard(label, value) {
	return `<div class="stat"><div class="value">${esc(value)}</div><div class="label">${esc(label)}</div></div>`;
}
