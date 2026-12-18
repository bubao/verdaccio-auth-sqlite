import type { Translator } from '../i18n';
import type { PasswordIssue } from '../password';

/**
 * 把结构化策略未通过项渲染成当前语言的原因列表（插件回调与管理台 REST 共用）。
 * @param t 当前语言的翻译函数
 * @param issues checkPassword 返回的结构化未通过项
 * @returns 以 '; ' 连接的原因文本
 */
export function describePasswordIssues(t: Translator, issues: PasswordIssue[]): string {
	return issues
		.map((issue) =>
			issue.code === 'min_length' ? t('policy.min_length', { min: issue.expected }) : t(`policy.${issue.code}`),
		)
		.join('; ');
}
