# Changelog

本项目所有重要变更将记录于此，格式参照 [Keep a Changelog](https://keepachangelog.com/zh-CN/)。

## [Unreleased]

## [0.0.2] - 2026-12-18

安全与工程化增强（登录防爆破、审计、分组授权 CLI、导入导出、token 清理、
WAL、CI、Docker Compose 等）全部落地，测试共 **94 个用例**，`src/` 覆盖率
保持 100%（新增 jest `coverageThreshold` 卡口）。

### 新增

- **登录防爆破**：`login_attempts` 表持久化失败计数与锁定截止时间；配置
  `max_login_failures`（默认 5，设 0 关闭）/ `lockout_minutes`（默认 15）。
  仅对存在的账号计数，认证成功自动清零，统一错误文案不泄露锁定状态。
- **审计事件表 `audit_events`**：记录认证成败、锁定、注册、改密、授权拒绝；
  配置 `audit_enabled`（默认开，写库失败不影响主流程）；CLI `audit:list`。
- **分组与包授权 CLI**（9 个命令）：`group:add / rename / remove / list /
  members / add-member / remove-member`、`grant <pkg> user:<u>|group:<g>`、
  `revoke ...`、`pkg:list [package]`。删除分组显式清理其授权行，
  避免外键 SET NULL 静默转为拥有者直授；补齐 `groups.name` 唯一索引。
- **用户导入/导出**：`user:export [--out file]` 导出含哈希的 JSON；
  `user:import <file|-> [--on-duplicate error|skip|overwrite]` 校验格式并汇总结果。
- **删除账号时清理 token**：npm token 由 Verdaccio 存储在
  `<storage>/.token-db.json`（不在插件 SQLite 内），新增
  `pnpm user:remove <username> --purge-tokens <storage-dir>` 原子移除该用户的
  token 记录；无记录时安全提示、非 JSON 文件拒绝写入以免破坏。
- **Docker Compose 一键模板**：`examples/Dockerfile`、`docker-compose.yml`、
  `config.docker.yaml`（端口 4873，SQLite 随 named volume 持久化）。
- **GitHub Actions CI**：Node 20/22/24 矩阵执行 lint + 覆盖率 + build。
- **上游同步脚本基础版** `scripts/sync-upstream.mjs`：只读对比本地 registry
  与上游版本差（absent-local / behind / ahead），支持 `--json`、`--fail-on-diff`。

### 变更

- SQLite 连接启用 **WAL + `busy_timeout=5000`**，并发读写更平滑。
- 包入口新增 `exports` 字段（types/require/import），ESM 侧经 Node 互操作直接可用。
- `prepublishOnly` 串起 lint + 覆盖率 + build + `npm pack --dry-run` 发布前检查。
- `doc/security.md` 补充 npm token 生命周期（§8）与登录防爆破（§9）；
  两个语言 README、配置参考与部署文档同步更新。
- 管理命令全面采用异步 fs API（`node:fs/promises`），运行期不再阻塞事件循环。

## [0.0.1] - 2026-12-18

首次正式发布。

### 重大变更

- **数据层切换：Prisma → `better-sqlite3` 直连**。数据库地址回归唯一来源
  （verdaccio 配置的 `url`），插件与管理命令打开库时自动执行幂等 DDL，
  空库无需任何初始化命令；移除 `DATABASE_URL` / `.env` / `prisma.config.ts`
  与代码生成、CLI 迁移流程。**已有数据库文件无需转换**（表结构保持一致）。
  - 新增 `src/db.ts`（`SqliteStore`：连接与全部参数化 SQL/事务）、
    `src/schema.ts`（幂等 DDL）、`src/roles.ts`（角色常量）；
    移除 `src/prisma.ts` 与 `src/migrate.ts`；
  - 依赖收缩：移除 `@prisma/client`、`@prisma/adapter-better-sqlite3`、
    `prisma`、`dotenv`，新增运行时依赖 `better-sqlite3`；
  - 远程注册（`adduser`）账号角色由历史的 `root` 收紧为 `user`（最小权限）；
    库内既有 `root` 仍按管理员对待。

### 新增

- 文档体系：
  - `doc/deployment.md` 部署教程（配置、冒烟测试、备份、排障）
  - `doc/architecture.md` 架构说明（模块职责、请求处理流程、数据访问层选型）
  - `doc/security.md` 安全须知（口令存储、密钥管理、数据文件保护）
  - `doc/migration-guide.md` 数据层升级指南（Prisma → better-sqlite3 直连）
  - `doc/configuration.md` 配置与 API 参考（回调协议、错误信息、导出类型）
  - `CONTRIBUTING.md` 开发与发布流程
  - `examples/` 可复用的 `config.yaml` 与 systemd 单元示例
  - `scripts/init.sql` 手工建表脚本（与 `src/schema.ts` 同一段 DDL）
- `README.zh-CN.md` 简体中文版，与英文 README 互相链接。
- `AuthPluginPackage` 类型导出，补齐 Verdaccio 运行时包描述字段。
- 测试共 62 个用例、4 个套件，`src/` 语句/分支/函数/行覆盖率均为 100%：
  - `index.test.ts` 插件单测（mock `SqliteStore`，含异常回退与防御分支）；
  - `db.test.ts` 真实 SQLite 集成测试（自动建表、凭据查询、分组授权、
    级联删除、`init.sql` 与 `schema.ts` 的 DDL 一致性校验）；
  - `cli.test.ts` 管理命令端到端测试（子进程真实执行，覆盖引导、鉴权、
    角色维护与保护规则）；
  - `roles.test.ts` 角色常量与判定。
- 仓库忽略规则完善：新增 `.eslintcache`、`.DS_Store`，去除冗余条目。
- 锁注册开关 `allow_registration`：设为 `false` 后远程 `npm adduser` 被拒绝，
  账号仅能由管理员经 `pnpm user:add` 创建。
- 用户管理命令（`scripts/users.mjs`）：`pnpm user:add / list / get / passwd /
  set-role / remove` 覆盖用户增删查改与角色管理；与插件共用 `SqliteStore`、
  哈希与角色常量，支持交互式（不回显）口令输入与自动化参数两种方式。
- 基于 `users.role` 的管理员模型（替代早期 `AUTH_SQLITE_ADMIN_TOKEN` 令牌门禁）：
  空库首个用户自动成为 `admin`；此后所有命令需 `--as <admin>` 通过其口令与
  角色校验；`user:set-role` 可授予/撤销 admin，且始终保留至少一名 admin
  （删除或降级最后一名 admin 会被拒绝）。
- `pnpm user:*` 命令直接使用现有编译产物 `lib/`，不再每条命令都先跑
  `pnpm build`（`prepare`/`prepack` 已负责构建；产物缺失时打印可操作提示）。

### 变更

- 依赖与工具链升级：TypeScript `5.9 → 6.0`、Jest `29 → 30`、
  ESLint `8 → 10`（flat config）、`@typescript-eslint 7 → 8`、
  `@verdaccio/types 10.5.2 → 10.8.0`。
- Node 引擎要求提升为 `^20.19 || ^22.12 || >=24`。
- 源码按职责拆分为 `src/index.ts` / `plugin.ts` / `db.ts` / `schema.ts` /
  `roles.ts` / `password.ts`；管理 CLI 在 `scripts/users.mjs`。
- ESLint 配置迁移：删除 `.eslintrc` 与 `.eslintignore`，改为 `eslint.config.mjs`。
- `pnpm-workspace.yaml` 放行 `better-sqlite3`、`esbuild`、`@parcel/watcher`
  的依赖构建脚本。
- 包管理器切换为 pnpm（移除 `package-lock.json`，新增 `pnpm-lock.yaml`）。

### 固定

- 认证失败统一返回 `error, try again`，不区分用户不存在与口令错误。
- 授权规则：未登记到 `packages` 表的包对所有已认证用户开放；存在授权记录时
  仅用户直授或分组命中放行，匿名一律拒绝。
