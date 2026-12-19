/** verdaccio.yaml 中 auth / middlewares / theme 段使用的插件名 */
export const PLUGIN_KEY = 'auth-sqlite';

/**
 * 审计单次读取上限（列表 / 导出共用）。
 *
 * 审计表只增不删（除手动 prune），全量返回会让管理台一次性序列化出巨大响应，
 * 既拖慢请求也放大内存峰值；因此所有读取路径都按此上限截断。
 */
export const AUDIT_QUERY_MAX_ROWS = 5000;
