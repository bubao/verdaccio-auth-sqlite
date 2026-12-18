import type { Messages } from './types';

/**
 * 把嵌套对象扁平化为点分键的消息表，例如
 * `{ ui: { nav: { users: '用户' } } }` -> `{ 'ui.nav.users': '用户' }`。
 *
 * 用于自定义语言文件与 config.yaml 内联 `messages`：既支持扁平点分键
 * （与内置目录一致），也允许按领域嵌套书写，二者等价。
 * 叶子必须是字符串；数组、数字等其他类型视为非法并抛错。
 * @param value 待扁平化的对象（通常来自 JSON 解析或配置读取）
 * @returns 点分键 -> 文案的消息表
 * @throws 输入不是普通对象，或某个叶子不是字符串/嵌套对象时抛出 Error
 */
export function flattenMessages(value: unknown): Messages {
	if (value === null || typeof value !== 'object' || Array.isArray(value)) {
		throw new Error('must be an object of message strings');
	}
	const out: Messages = {};
	walk(value as Record<string, unknown>, '');
	return out;

	function walk(node: Record<string, unknown>, prefix: string): void {
		for (const [key, child] of Object.entries(node)) {
			const path = prefix ? `${prefix}.${key}` : key;
			if (typeof child === 'string') {
				out[path] = child;
				continue;
			}
			if (child !== null && typeof child === 'object' && !Array.isArray(child)) {
				walk(child as Record<string, unknown>, path);
				continue;
			}
			throw new Error(`key "${path}" must be a string or a nested object`);
		}
	}
}
