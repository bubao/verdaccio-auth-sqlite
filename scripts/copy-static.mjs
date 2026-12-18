#!/usr/bin/env node
/**
 * 把管理台前端（无构建原生 ES module）复制到编译产物。
 *
 * 源码位于 src/admin/static，ts-jest 直接读取；发布包由 tsc 输出到
 * lib/src/admin，前端不是 TS、不会被 tsc 拷贝，因此构建末尾统一复制一份，
 * 保证运行时 `ADMIN_STATIC_DIR` 在源码态与编译态都是 `__dirname/static`。
 */
import { cp, mkdir } from 'node:fs/promises';

const source = new URL('../src/admin/static/', import.meta.url);
const target = new URL('../lib/src/admin/static/', import.meta.url);
await mkdir(target, { recursive: true });
await cp(source, target, { recursive: true });
