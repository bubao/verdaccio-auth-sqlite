# 数据层升级指南：Prisma → better-sqlite3 直连

本插件的数据访问已从 Prisma（含 driver adapter 与 CLI 迁移流程）切换为
`better-sqlite3` 直连。**已有数据库文件无需任何转换**：表名、列名与唯一索引
在历次实现中保持一致，直接沿用即可。本文记录变化与升级步骤。

## 1. 为什么要切换

Prisma 7 将连接串从 schema 移至 `prisma.config.ts`，并要求独立的 CLI / 生成 /
迁移流程：

- 数据库地址出现两个来源（运行时读配置 `url`，迁移读环境变量 `DATABASE_URL`），
  容易漂移；
- npm 部署需要额外发布 schema/migrations，运行依赖 prisma CLI；
- 插件定位是"单文件、零外部依赖"，ORM 的重量与这条定位不符。

改为 `better-sqlite3` 直连后：

- **地址唯一来源**：只有 verdaccio 配置里的 `url`；没有 `.env` / `DATABASE_URL`；
- **打开即就绪**：插件与管理命令在打开数据库时执行幂等 DDL（`CREATE ... IF NOT
  EXISTS`），空库自动建表，无生成、无迁移命令；
- **依赖收缩**：移除 `@prisma/client`、adapter、`prisma` CLI、`dotenv`。

## 2. 升级步骤（针对使用旧版本插件的部署）

1. 备份数据库文件（`sqlite3 data/verdaccio.db ".backup '...'"`）；
2. 更新到新版本插件（npm 包或源码仓库）；
3. 确认 `config.yaml` 中 `auth.auth-sqlite.url` 指向原数据库文件（结构与现版本
   兼容，首次启动自动补齐缺失对象）；
4. 删除旧的初始化动作：`.env`、`DATABASE_URL`、`prisma generate` /
   `prisma migrate deploy` / `pnpm db:setup` 等命令均已不再需要；
5. 启动 Verdaccio 并做冒烟测试（`npm adduser` / `npm login` / `npm publish`）。

> 若你在旧版本中曾使用 `pnpm user:*` 管理命令，升级后依然可用（源码仓库内），
> 其 `--secret` / `AUTH_SQLITE_PASSWORD_SECRET` 仍需与 `password_secret` 一致。

## 3. 代码层面的对应变化

| 旧（Prisma） | 新（better-sqlite3） |
| --- | --- |
| `src/prisma.ts`（adapter 装配） | 已移除；连接在 `src/db.ts` 的 `SqliteStore` 构造函数中完成 |
| `src/schema.prisma` + `prisma/migrations/` | `src/schema.ts` 的 `SCHEMA_SQL` + `scripts/init.sql` |
| `prisma.users.findFirst({ username, password })` | `store.findByCredentials(username, hash)` |
| `prisma.$transaction(...)` | `store.deleteUserCascade(id)`（内部事务） |
| `.env` / `DATABASE_URL` / `prisma.config.ts` | 无（地址只在 verdaccio 配置 `url`） |

自定义配置类型不变：`AuthSqliteConfig.url` / `password_secret` /
`allow_registration`。远程注册用户的默认角色由历史的 `root` 收紧为 `user`
（最小权限）；历史数据中的 `root` 仍按管理员对待。

## 4. Node 与工具链

- Node.js `^20.19 || ^22.12 || >=24`（工具链基线，不支持 Node 18）；
- TypeScript 6.0、Jest 30、ESLint 10（flat config）——与上一代保持一致。

## 5. 升级检查清单

- [ ] 备份现有 SQLite 文件
- [ ] `config.yaml` 的 `auth.auth-sqlite.url` 指向原库文件（建议绝对路径）
- [ ] 移除 `.env`、`DATABASE_URL` 及 prisma 相关脚本/文档引用
- [ ] 源码用户重新 `pnpm install && pnpm build`
- [ ] 启动 Verdaccio 后用 `npm login` 验证存量账号仍可认证
