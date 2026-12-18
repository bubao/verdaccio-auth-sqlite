#!/usr/bin/env node
/**
 * 构建前清理编译产物目录。
 *
 * lib/ 是纯生成物（gitignore）；历史遗留的旧布局文件（如单文件版 schema.js）
 * 曾与现行 lib/src/schema/index.js 并存并遮蔽模块解析，导致测试与 CLI 行为异常。
 * 每次构建前整体删除可杜绝这类残留。
 */
import { rm } from 'node:fs/promises';

const libDir = new URL('../lib/', import.meta.url);
await rm(libDir, { recursive: true, force: true });
