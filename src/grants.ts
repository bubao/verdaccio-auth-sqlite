import type { Translator } from './i18n';
import type { SqliteStore } from './db';

/**
 * 包授权目标的共享解析（管理 REST API 与本地 CLI 共用同一套校验）。
 *
 * 目标写法固定为 `user:<用户名>` / `group:<分组名>`；前缀缺失、为空或指向不存在的
 * 对象都在这里统一拒绝，避免两个入口对同一输入给出不同结论。
 */

/** 已解析的授权目标 */
export interface GrantTarget {
	kind: 'user' | 'group';
	name: string;
}

/** 解析 "user:<name>" / "group:<name>"；非法返回 null（仅本模块内部使用） */
function parseGrantTarget(spec: string): GrantTarget | null {
	if (spec.startsWith('user:')) {
		const name = spec.slice('user:'.length);
		return name.length > 0 ? { kind: 'user', name } : null;
	}
	if (spec.startsWith('group:')) {
		const name = spec.slice('group:'.length);
		return name.length > 0 ? { kind: 'group', name } : null;
	}
	return null;
}

/** 解析失败（HTTP 语义由路由层映射，CLI 直接展示 message） */
export interface GrantResolutionError {
	status: 400 | 404;
	code: 'target_invalid' | 'not_found';
	message: string;
}

/** 解析成功：必有 userId 或 groupId 之一 */
export type GrantResolution = { userId: number } | { groupId: number } | GrantResolutionError;

/**
 * 把授权目标字符串解析成库内 id。
 * @param store 只需 findByUsername / findGroupByName 两个查询
 * @param t 文案函数
 * @param spec 形如 "user:alice" / "group:frontend"
 */
export function resolveGrantTarget(
	store: Pick<SqliteStore, 'findByUsername' | 'findGroupByName'>,
	t: Translator,
	spec: string,
): GrantResolution {
	const target = parseGrantTarget(spec);
	if (!target) {
		return { status: 400, code: 'target_invalid', message: t('ui.error.target_invalid', { spec }) };
	}
	if (target.kind === 'user') {
		const user = store.findByUsername(target.name);
		if (!user) {
			return { status: 404, code: 'not_found', message: t('ui.error.not_found', { what: target.name }) };
		}
		return { userId: user.id };
	}
	const group = store.findGroupByName(target.name);
	if (!group) {
		return { status: 404, code: 'not_found', message: t('ui.error.not_found', { what: target.name }) };
	}
	return { groupId: group.id };
}
