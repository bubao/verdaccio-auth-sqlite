import type { MessageKey } from './zh-CN';
import { CLI } from './en-US.cli';
import { CORE } from './en-US.core';
import { UI } from './en-US.ui';

/** English message table; every key must exist here (checked against the zh-CN table). */
export const MESSAGES: Record<MessageKey, string> = {
	...CORE,
	...CLI,
	...UI,
};
