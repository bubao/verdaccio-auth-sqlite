# 架构说明

本文解释 `verdaccio-auth-sqlite` 的设计：模块划分、请求处理流程、数据流，以及
数据访问层的选型理由。

## 1. 总览

插件运行在 Verdaccio 进程内，承担三类职责：

- **认证**：校验用户名/口令，返回用户所在分组（`authenticate`）。
- **包级授权**：`allow_access` / `allow_publish` / `allow_unpublish`。
- **用户管理**：`adduser` 注册、`changePassword` 修改口令。

所有状态保存在单个 SQLite 文件中，通过 `better-sqlite3` 进程内同步驱动直连访问，
无外部数据库、无迁移工具依赖。数据库地址唯一来源是 verdaccio 配置里的 `url`。

```
┌────────────┐   auth 配置    ┌──────────────────────┐   SQL    ┌──────────┐
│  Verdaccio │ ─────────────▶ │ AuthSqlitePlugin     │ ───────▶ │  SQLite  │
│  (宿主)    │ ◀───────────── │  ├ authenticate      │ ◀─────── │  *.db    │
└────────────┘   回调结果     │  ├ allow_* / authorize│          └──────────┘
                              │  ├ adduser            │
                              │  └ changePassword     │
                              └──────────┬───────────┘
                                         │ 调用
                              ┌──────────▼───────────┐
                              │ SqliteStore (db/)    │
                              │ + SCHEMA_SQL(schema/)│
                              └──────────────────────┘
```

另有一条**本地管理链路**：`scripts/users.mjs` 复用同一个 `SqliteStore` 与
`hashPassword` / 角色常量，因此 CLI 与运行时行为完全一致。

## 2. 模块职责

| 模块 | 职责 |
| --- | --- |
| `src/index.ts` | 包入口：默认插件类、`PLUGIN_KEY`、i18n 编程式 API |
| `src/plugin.ts` | `AuthSqlitePlugin`：对外回调协议，委托 `auth/` 服务；挂载管理 API |
| `src/config.ts` | `createPluginContext()`：配置解析与默认值、语言目录、翻译器 |
| `src/db/` | `connection.ts`（连接/WAL/DDL/迁移）、`store.ts`（`SqliteStore`：生命周期、查询 mixin、热备）、`queries/`（按领域的参数化 SQL） |
| `src/schema/` | 幂等 DDL：`tables/*.ts` 建表、`indexes.ts` 索引，由 `index.ts` 拼成 `SCHEMA_SQL`；依赖当前数据的部分唯一索引另置 `PARTIAL_INDEX_SQL`，由 `db/connection.ts` 在合并去重后创建 |
| `src/auth/` | `createAuthService()` 装配 authenticate / authorize / adduser / changePassword；失败计数与锁定窗口抽到 `lockout.ts`，npm 登录与管理 API 共用 |
| `src/admin/` | 管理 REST API：框架无关核心 `router.ts` + Express 挂载 `mount.ts` |
| `src/i18n/` | 消息目录（zh-CN / en-US）：`locales/`、运行时引擎 `core.ts`、目录加载 `loader.ts` |
| `src/roles.ts` | `admin` / `user` 角色常量与判定（插件与 CLI 共用） |
| `src/password.ts` | `hashPassword()`：PBKDF2（每账号随机盐 + pepper，迭代可配）；`verifyPassword()`：常量时间校验并兼容历史哈希；`checkPassword()`：结构化策略结果 |

类型定义分三处集中：仓库根的 `types/index.ts`（Verdaccio 配置相关）、
`src/db/types.ts`（表行与查询入参）、`src/auth/types.ts`（认证服务协议）。
构建产物输出到 `lib/`（npm 包仅含 `lib/`）。

## 3. 请求处理流程

### 3.1 认证 `authenticate`

```
username/password（外加配置 pepper）
   │
   ▼
store.findByCredentials(username, password, secret)
   │ 库外 verifyPassword(库内哈希, 明文, pepper)：常量时间比较
   │ 未命中                                        │ 命中
   ▼                                               ▼
cb(getInternalError('error, try again'), false)   store.groupsOf(user.id)
                                                    │ JOIN group_users/groups 去重
                                                    ▼
                                            cb(null, ['group-a', ...])
```

- 任何异常（SQL/IO）都转为 `error, try again`，不向调用方泄露细节。
- 日志：未命中 `logger.debug`，异常 `logger.error`。

### 3.2 授权 `allow_access` / `allow_publish` / `allow_unpublish`

三者共用 `auth/authorize.ts` 的授权函数（由 `createAuthorize(options)` 注入依赖）：

```
user?.name 为空 ──▶ 拒绝（匿名一律拒绝）
   │
   ▼
store.findByUsername(user.name)          ← 账号必须存在于库中
   │ 不存在
   ▼ 拒绝
store.isPackageGranted(record, pkg.name, defaultPolicy)：
   ├─ 无命中登记（精确名 / @scope/* 通配） ──▶ 按 default_policy（allow / deny）
   ├─ 命中登记但 packages_access 无记录 ──▶ 按 default_policy
   ├─ 任一命中登记存在用户直授（user_id 命中）──▶ 放行
   └─ 仅分组授权：group_users 命中任一登记 ──▶ 放行；否则拒绝
```

### 3.3 用户管理

- `adduser`：先 `findByUsername` 查重 → `createUser`（每账号随机盐 + pepper 的
  PBKDF2 哈希入库，角色固定为 `user`）→ 回调 `(null, [])`（按 `AuthCallback`
  真实签名回传空数组，见 `succeed`）。
- `changePassword`：先用旧口令走 `findByCredentials` 校验 → `updatePassword`
  写新哈希 → 回调 `(null, [])`。

## 4. 数据模型要点

```
users ──< group_users >── groups（owner_id 指向 users）
packages（name + scope）──< packages_access >── users / groups
```

- `packages` 中 `name + scope` 唯一，另有 `(name) WHERE scope IS NULL` 部分唯一
  索引兜住 NULL 语义；`packages_access` 对 `(package_id, user_id)`（仅直授行，
  `WHERE group_id IS NULL`）、`(package_id, group_id)` 分别唯一。
- 授权判定只读 `packages`、`packages_access` 与 `group_users`；历史版本遗留的
  `group_scopes` / `group_scopes_users` 死表、以及 `packages.group_id / owner_id / access` 与 `group_users.role` 死列在打开时由 `migrate()` 删除（参与外键定义的
  列需重建表，实测 SQLite 3.53.2 拒绝直接 DROP COLUMN）。
- `packages_access.package_id` 是指向 `packages(id)` 的外键且 `ON DELETE CASCADE`；
  旧库首次打开会重建该表补齐外键并保留既有授权行。
- 完整 DDL 在 `src/schema/`（表 + 索引），手工初始化脚本见 `scripts/init.sql`
  （内容 = `SCHEMA_SQL` + `PARTIAL_INDEX_SQL`，与源码同源于构建产物）。

## 5. 数据访问层选型

插件直接依赖 `better-sqlite3`（`SqliteStore` 封装全部 SQL），不再引入 ORM/
查询构造器：

- **单一事实源**：数据库地址只来自 verdaccio 配置的 `url`，插件启动即打开并
  执行幂等 DDL——没有 `DATABASE_URL`、`.env`、代码生成或独立迁移步骤；
- **零外部工具**：SQLite 是进程内同步驱动，装完依赖即可用，部署链路最短；
- **类型集中**：表结构只在 `schema/` 的 DDL 中定义，查询集中在 `db/queries/`，
  参数化占位符（`?`）执行避免 SQL 注入；
- 代价：失去 ORM 级的编译期校验，新增查询需同步维护 `db.test.ts` 集成用例。

注意：`better-sqlite3` 是原生模块，安装脚本已在 `pnpm-workspace.yaml` 的
`onlyBuiltDependencies` 中放行；离线/受限环境需手工编译，见部署文档。

## 6. 生命周期与并发

- Verdaccio 在加载插件时为每个 auth 插件创建一个实例（单例），构造函数完成
  配置解析并打开数据库（首次打开即建表）。
- 进程内共享该连接，不显式关闭（随进程退出释放）。
- 连接默认启用 **WAL + `busy_timeout=5000`**：读不再被写阻塞、偶发锁等待而非
  直接报错（`:memory:` 库上自动保持 memory，无副作用）；SQLite 写入本身仍是
  串行的，私有仓库的认证/发布频率下足够，更高并发写需求应评估客户端-服务器型
  数据库（将超出本插件的单文件定位）。

## 7. 日志

所有日志经 Verdaccio 注入的 `logger`（`debug` / `info` / `warn` / `error`），
消息统一带 `[auth-sqlite]` 前缀与 `@{username}` / `@{pkg}` 占位，便于按前缀
过滤。日志不包含口令等敏感信息。
