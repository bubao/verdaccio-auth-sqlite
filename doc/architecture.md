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
                              │ SqliteStore (db.ts)  │
                              │ + SCHEMA_SQL(schema) │
                              └──────────────────────┘
```

另有一条**本地管理链路**：`scripts/users.mjs` 复用同一个 `SqliteStore` 与
`hashPassword` / 角色常量，因此 CLI 与运行时行为完全一致。

## 2. 模块职责

| 模块 | 职责 |
| --- | --- |
| `src/index.ts` | 包入口，re-export 默认插件类、`PLUGIN_KEY`、`AuthPluginPackage` |
| `src/plugin.ts` | `AuthSqlitePlugin`：对外回调协议、授权判定、数据库操作编排、日志 |
| `src/db.ts` | `SqliteStore`：better-sqlite3 连接、全部参数化 SQL 与事务 |
| `src/schema.ts` | `SCHEMA_SQL`：幂等 DDL，打开数据库时执行（空库自动建表） |
| `src/roles.ts` | `admin` / `user` 角色常量与判定（插件与 CLI 共用） |
| `src/password.ts` | `hashPassword()`：PBKDF2 策略（算法/迭代/盐值语义） |

类型定义集中在仓库根的 `types/index.ts`（`AuthSqliteConfig`、`CustomConfig`、
`AuthPluginPackage`）。构建产物输出到 `lib/`（npm 包仅含 `lib/`）。

## 3. 请求处理流程

### 3.1 认证 `authenticate`

```
username/password
   │
   ▼
hashPassword(password, password_secret)
   │
   ▼
store.findByCredentials(username, hash)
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

三者共用私有方法 `authorize(user, pkg, cb)`：

```
user?.name 为空 ──▶ 拒绝（匿名一律拒绝）
   │
   ▼
store.findByUsername(user.name)          ← 账号必须存在于库中
   │ 不存在
   ▼ 拒绝
store.isPackageGranted(record, pkg.name)：
   ├─ packages 表无该包           ──▶ 放行（未登记的包不管控）
   ├─ packages_access 无记录      ──▶ 放行
   ├─ 用户直授（user_id 命中）     ──▶ 放行
   └─ 仅分组授权：group_users 命中  ──▶ 放行；否则拒绝
```

### 3.3 用户管理

- `adduser`：先 `findByUsername` 查重 → `createUser`（PBKDF2 哈希入库，角色
  固定为 `user`）→ 回调 `(null, true)`（Verdaccio 运行时约定，见 `succeed`）。
- `changePassword`：先用旧口令走 `findByCredentials` 校验 → `updatePassword`
  写新哈希 → 回调 `(null, true)`。

## 4. 数据模型要点

```
users ──< group_users >── groups
  │                          │
  │                          └──< packages（group_id 可选）
  └──< packages（owner_id 可选）
packages ──< packages_access >── users / groups
```

- `packages` 中 `name + scope` 唯一；`packages_access` 对
  `(package_id, user_id)`、`(package_id, group_id)` 分别唯一。
- 授权判定只读 `packages` 与 `packages_access`（以及 `group_users`），不依赖
  `group_scopes` 系列表。
- 完整 DDL 在 `src/schema.ts`，手工初始化脚本见 `scripts/init.sql`。

## 5. 数据访问层选型

插件直接依赖 `better-sqlite3`（`SqliteStore` 封装全部 SQL），不再引入 ORM/
查询构造器：

- **单一事实源**：数据库地址只来自 verdaccio 配置的 `url`，插件启动即打开并
  执行幂等 DDL——没有 `DATABASE_URL`、`.env`、代码生成或独立迁移步骤；
- **零外部工具**：SQLite 是进程内同步驱动，装完依赖即可用，部署链路最短；
- **类型集中**：表结构只在 `schema.ts` 的 DDL 中定义，查询集中在 `db.ts`，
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
