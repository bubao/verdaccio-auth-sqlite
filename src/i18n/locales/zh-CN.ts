import { CLI } from './zh-CN.cli';
import { CORE } from './zh-CN.core';
import { UI } from './zh-CN.ui';

/**
 * 简体中文消息表（键的事实来源：新增键只需在此链路的文件中添加，
 * en-US 侧由 `Record<MessageKey, string>` 强制对齐）。
 */
export const MESSAGES = {
	...CORE,
	...CLI,
	...UI,
};

/** 全部消息键（由中文表的键推导） */
export type MessageKey = keyof typeof MESSAGES;
