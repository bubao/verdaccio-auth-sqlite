# verdaccio-auth-sqlite

[![npm version](https://img.shields.io/npm/v/verdaccio-auth-sqlite.svg)](https://www.npmjs.com/package/verdaccio-auth-sqlite) [![npm license](https://img.shields.io/npm/l/verdaccio-auth-sqlite.svg)](https://www.npmjs.com/package/verdaccio-auth-sqlite) [![node](https://img.shields.io/node/v/verdaccio-auth-sqlite.svg)](https://www.npmjs.com/package/verdaccio-auth-sqlite)

[English](README.md) | 简体中文

基于单个 SQLite 文件的 Verdaccio 认证插件。用户、分组、包级授权、登录锁定、审计与一次性邀请码
全部存放在一个数据库中，通过 `better-sqlite3` 直连打开——无需外部数据库，无需代码生成，
也无需任何迁移步骤。

本包自带浏览器管理台，由其中间件挂在 `/admin-sqlite/` 下（REST API 位于 `/admin-sqlite/api`）。它不占用 `theme` 槽位，默认的 `@verdaccio/ui-theme` 原样保留，两个界面在 Verdaccio 6 与 7 上并存。

## 特性

- **SQLite 即全部状态**：账号、分组、包授权、锁定计数与审计事件都在一个文件里；空库在插件
  启动打开时自动建表（幂等 DDL），开箱即用。
- **PBKDF2 口令哈希**：每账号独立随机盐 + 可选 pepper，常量时间校验，兼容历史哈希。
- **防爆破**：持久化失败计数与锁定窗口，npm 登录与管理 HTTP API 共用同一策略
  （`max_login_failures` / `lockout_minutes`）。
- **包级授权**：未登记（精确名或 `@scope/*`）的包按 `default_policy` 处理（缺省对所有已认证
  用户开放，设为 `deny` 即成白名单）；一旦命中带授权的登记，访问需要用户直授或所属分组命中，
  多条登记取并集。匿名一律拒绝。
- **审计**：认证成败、注册、改密与拒绝记录，可导出、按日清理。
- **内置 i18n**：`zh-CN` / `en-US` 消息目录，语言标签宽容解析；约定目录 `./locales`
  自动加载（YAML 或 JSON、点分键或嵌套对象均可），改写任意文案无需动代码；
  插件日志、CLI 与报错统一走同一目录。
- **两个管理面**：`/admin-sqlite/api` 下的框架无关 REST API，以及 `/admin-sqlite/` 下的自带网页管理台——不动默认 Web UI。
- **源码仓库自带运维工具**：用户 / 分组 / 授权 / 邀请码 / 导入导出 CLI、`VACUUM INTO`
  在线热备、安全状态总览与 npm token 清单。

## 环境要求

- Node.js ^20.19 || ^22.12 || >=24（工具链基线，不再支持 Node 18）
- Verdaccio 6.x 或 7.x——两个系列都由端到端用例（`examples/e2e/run.mjs`）覆盖，CI 实测版本为 6.11.5 与 7.2.0
- pnpm（本仓库使用 pnpm workspaces 配置）

## 安装

```bash
pnpm add verdaccio-auth-sqlite            # 认证插件 + 管理 REST API + 自带网页管理台
```

管理台由本包提供，无需再装单独的主题包。

## 快速开始

```yaml
# config.yaml
storage: ./storage
plugins: ./plugins # 默认插件目录；全局安装时可省略

auth:
    auth-sqlite:
        url: file:/opt/verdaccio/data/verdaccio.db
        password_secret: change-me-to-a-long-random-string

middlewares:
    auth-sqlite:
        enabled: true # 挂载 /admin-sqlite 管理台与 REST API（默认 true）
```

```bash
# 首次启动：在本地创建首个管理员（源码仓库内）
export AUTH_SQLITE_PASSWORD_SECRET=change-me-to-a-long-random-string
pnpm user:add alice          # 空库中的第一个账号自动成为 admin

npm adduser --registry http://localhost:4873
```

浏览器访问 `/admin-sqlite/` 打开管理台，`/admin-sqlite/api/*` 为 REST API；默认 Verdaccio Web UI 仍保留在 `/`。

## 配置参考

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `url` | 必填 | 数据库位置的唯一来源。`file:` 前缀可选、内部会剥离；相对路径以 Verdaccio 进程 cwd 为基准，生产环境请用绝对路径。 |
| `password_secret` | `''` | 混入每个 PBKDF2 哈希的 pepper。每个账号另有独立随机盐（`v1$<迭代数>$<盐>$<摘要>`），相同口令不会产生相同哈希。允许留空，但生产环境应设置长随机值。 |
| `password_iterations` | `10000` | PBKDF2 迭代次数，必须为正整数，非法值回落默认值。 |
| `allow_registration` | `true` | 设为 `false` 后远程 `npm adduser` 被拒绝，除非提交的口令是有效的一次性邀请码（`invite:create`）。本地管理员建号始终可用。 |
| `max_login_failures` | `5` | 连续失败达到该值即锁定；只对存在的账号计数；`0` 关闭该功能。 |
| `lockout_minutes` | `15` | 锁定时长（分钟）。 |
| `audit_enabled` | `true` | 向 `audit_events` 写入认证成败、注册、改密与拒绝；写库失败不影响主流程。 |
| `password_policy` | — | `adduser` / `changePassword` 的可选强度策略：`min_length`、`require_mixed_case`、`require_number`（全部可选，未配置不校验）。 |
| `password_max_age_days` | `0` | 口令最长存活天数，`0` 表示永不过期。过期后登录被拒并写入 `auth.expired` 审计事件，改密后恢复。 |
| `locale` | `zh-CN` | 插件日志 / 回调文案与 CLI 的语言：`zh-CN`、`en-US` 或经语言目录注册的任意标签。解析宽容（`zh` / `zh_CN` / `zh-Hans` / `EN-us`），无法识别回落 `zh-CN`。 |
| `locale_dir` | `./locales` | 自定义语言目录，叠加在内置目录之上。**缺省为 Verdaccio 进程 cwd 下的 `locales/`**，存在即自动加载（无需配置；默认目录不存在不算错误）。支持 `<tag>.json`、`<tag>.yaml`/`.yml` 与 CJS `<tag>.js`/`.cjs`；新文件名即新语言。显式配置的目录读不到仍会在启动时报错。 |
| `messages` | — | 以点分键（或嵌套对象）内联在 `auth.auth-sqlite` 下的覆盖项，优先级最高，盖过任何语言文件。 |
| `middleware_enabled` | — | 优先于 `middlewares.auth-sqlite.enabled`；为 `false` 时卸载 `/admin-sqlite`，不影响认证本身。 |
| `default_policy` | `'allow'` | 包未命中任何「带授权的登记」时的默认策略：`allow` 放行（缺省），`deny` 只允许被登记且有授权的包（白名单）。匿名访问与该项无关，一律拒绝。 |
| `locale_check` | `off` | 启动时拿内置键集校验自定义 / 内联文案：`warn` 逐条告警未知键，`error` 直接启动失败；缺键不报。 |

自定义语言示例——YAML（等价于 JSON + 点分键）：

```yaml
# locales/fr-FR.yaml   （进程 cwd 下的 ./locales 会被自动读取）
error:
    generic: 'Une erreur est survenue, réessayez plus tard'
cli:
    error:
        limit_positive: 'limit doit être un entier positif'
```

插件侧配 `locale: fr-FR`；CLI 用 `--locale fr-FR` 或 `AUTH_SQLITE_LOCALE=fr-FR`，
也可按次指定目录 `--locale-dir <dir>`。未改写的键自动回落内置中文，因此最小改写只需一行。
源码仓库里可用 `pnpm locale:check ./locales --strict` 体检语言文件（未知键或缺键退出码非零），
用 `pnpm locale:dump fr-FR` 导出合并后的全量文案；插件侧还可设 `locale_check: warn|error`
在启动时列出（或直接拒绝）内置目录之外的未知键。

数据库在插件启动时打开并执行幂等 DDL，空文件自动就绪——没有 `DATABASE_URL`、`.env`、
代码生成或迁移步骤。同一段 DDL 也放在 [scripts/init.sql](scripts/init.sql)，可手工预建
（`sqlite3 data/verdaccio.db < scripts/init.sql`）。

> **注意** —— SQLite 访问依赖原生模块 `better-sqlite3`。其安装脚本已在
> `pnpm-workspace.yaml` 中放行；若离线打包依赖或忽略构建脚本，请在安装后手动编译。

## 授权规则

- `authenticate` 校验 PBKDF2 哈希并返回用户所在分组名，与其他 Verdaccio 认证插件一致。
- `allow_access` / `allow_publish` / `allow_unpublish` 共用一条规则：包名未命中任何登记
  （精确包名或 `@scope/*`）时按 `default_policy` 处理（缺省 `allow`，`deny` 即白名单）；
  命中带授权的登记后，访问需要用户直授或所属分组命中，多条命中取并集。匿名调用一律拒绝。
- `adduser` 拒绝重名，且始终注册普通 `user` 账号（最小权限）。`allow_registration: false`
  时提交的口令必须是未使用、未过期的邀请码；开户成功后原子标记已用，并发抢用则回滚新建账号。
- `changePassword` 先校验旧口令再保存新口令。

## 管理

### Web UI

管理台是无构建 ES module SPA，随本包发布（源码 `src/admin/static`，包内
`lib/src/admin/static`），由插件中间件挂在 `/admin-sqlite/`。因为占据的是子路径而非
`theme` 槽位，它与 `@verdaccio/ui-theme` 并存，也适配反向代理的 `url_prefix`
（SPA 基路径优先取注入配置，否则从 `location.pathname` 推导）。界面与下文 REST API 通信。

### 管理 REST API

由 `middlewares.auth-sqlite.enabled`（默认 `true`）挂载在 `/admin-sqlite` 下，使用数据库中
`admin` 角色的 HTTP Basic Auth 鉴权，并与 npm 登录共用失败计数与锁定；同时也接受宿主已
验证身份（`req.remote_user`，例如 npm 登录端点签发的 token），Web 管理台在 Verdaccio 7+
上正是走这条链路。覆盖用户、分组、包授权、邀请码与审计查询。

### 本地 CLI（源码仓库）

`scripts/users.mjs` 命令行随本仓库提供，不在 npm 包内，使用数据库中的 `admin` 角色鉴权：

```bash
export AUTH_SQLITE_PASSWORD_SECRET=<与 config.yaml 中相同的 secret>
pnpm user:add alice            # 空库中的第一个账号自动成为 admin
pnpm user:list --as alice      # 先验证 alice 的凭据，再列出
```

| 范围 | 命令 |
| --- | --- |
| 用户 | `user:add` `user:list` `user:get` `user:passwd` `user:set-role` `user:disable` `user:enable` `user:remove` `user:export` `user:import` |
| 分组 | `group:add` `group:rename` `group:remove` `group:list` `group:members` `group:add-member` `group:remove-member` |
| 包授权 | `grant` `revoke` `pkg:list` |
| 审计 | `audit:list` `audit:export` `audit:prune` |
| 备份与安全 | `db:backup` `db:restore` `security:status` `tokens:list` |
| 邀请码 | `invite:create` `invite:list` `invite:revoke` |

```bash
pnpm db:backup ./backup-$(date +%F).db --as alice          # 在线热备（VACUUM INTO）
pnpm db:restore ./backup-2026-12-19.db --as alice         # 恢复到 --db（先做 integrity_check）
pnpm security:status --as alice                             # 有失败计数 / 锁定的账号
pnpm tokens:list bob --storage ./storage --as alice        # bob 的 npm token
pnpm audit:prune --before 2026-01-01 --as alice            # 清理历史审计
pnpm invite:create --note "for contractor" --expires-in 7 --as alice
```

CLI 的所有输出（帮助、提示、报错、成功信息）与插件共用同一 i18n 目录；语言解析顺序为
`--locale <tag>` > `AUTH_SQLITE_LOCALE` > `zh-CN`，语言目录缺省同样取 cwd 下的 `locales/`。
仓库自带两个文案工具：`pnpm locale:check [dir] [--strict]` 比对内置键集合
（未知键恒失败，缺键在 `--strict` 下失败）、`pnpm locale:dump [tag] [--out file]`
导出合并后的全量文案。

删除账号默认不会清掉已签发的 npm token（它们存放在本插件数据库之外的
`<storage>/.token-db.json`）。需要一并回收时用
`pnpm user:remove <username> --purge-tokens <storage-dir>`，见
[doc/security.md](doc/security.md) §8。

修改口令有两条路径：Web UI 登录后在账号设置中修改（走 `changePassword`），或管理员重置
（`pnpm user:passwd <username> --as <admin>`，无需旧口令）。

恢复用 `pnpm db:restore <source> --db file:<path>`：源文件先以只读方式通过
`PRAGMA integrity_check`，再用同目录临时文件原子替换目标。覆盖既有库需要 `--force`
与有效的管理员凭据；目标旁残留 `-wal`/`-shm`（服务未停）会被拒绝。完整的
「停服—备份—丢失—恢复—冒烟」演练脚本见 [doc/deployment.md](doc/deployment.md) §7.1–§7.2。

禁用账号（`pnpm user:disable <username> --as <admin>`）可逆且比删除轻量：写入
`users.disabled_at` 后，该账号的 npm 登录与管理接口调用一律被拒（不计失败、不触发锁定），
授权 / 分组 / 审计记录全部保留，`user:enable` 即时恢复；最后一名处于启用状态的管理员受保护。
管理 REST API 对应端点为 `POST /admin-sqlite/api/users/<username>/disable|enable`，
详见 [doc/deployment.md](doc/deployment.md) §6。

## 数据模型

| 表                | 用途                                                                                       |
| ----------------- | ------------------------------------------------------------------------------------------ |
| `users`           | 账号；`username`、`password`、`role`（`admin`/`user`）、可空 `disabled_at`（禁用标记）     |
| `groups`          | 由用户拥有的分组                                                                           |
| `group_users`     | 用户-分组关系（`role` 默认 `owner`）                                                       |
| `packages`        | 包登记（`name` + `scope` 唯一）                                                            |
| `packages_access` | 授权：每包/用户或每包/分组一行；`package_id` 带指向 `packages` 的 `ON DELETE CASCADE` 外键 |
| `login_attempts`  | 失败计数与锁定截止（防爆破，见 [doc/security.md](doc/security.md) §9）                     |
| `audit_events`    | 审计（认证成败、注册、改密、拒绝）                                                         |
| `invites`         | `allow_registration: false` 时受控注册用的一次性邀请码                                     |

## 文档

| 文档                                         | 内容                                                      |
| -------------------------------------------- | --------------------------------------------------------- |
| [doc/configuration.md](doc/configuration.md) | 配置参考与 REST API 契约                                  |
| [doc/deployment.md](doc/deployment.md)       | 部署教程：配置、冒烟测试、备份、排障                      |
| [doc/migration.md](doc/migration.md)         | 从 verdaccio-sqlite / htpasswd / 官方 auth 迁入的迁移指南 |
| [doc/security.md](doc/security.md)           | 安全须知（token 生命周期 §8、防爆破 §9 等）               |
| [doc/benchmarks.md](doc/benchmarks.md)       | 实测认证 QPS / 审计开销 / 查询计划与供应链审计            |
| [doc/architecture.md](doc/architecture.md)   | 模块职责与请求处理流程                                    |
| [examples/](examples/)                       | 可复用的 `config.yaml`、Docker Compose 模板、E2E 脚本     |
| [CONTRIBUTING.md](CONTRIBUTING.md)           | 开发与发布流程                                            |
| [CHANGELOG.md](CHANGELOG.md)                 | 版本历史                                                  |

## Docker Compose

一键模板在 `examples/`：`docker compose up -d --build`（端口 4873，SQLite 存于 named volume）。见 [examples/README.md](examples/README.md)。

## 开发

```bash
pnpm install        # 安装依赖并构建 lib/
pnpm build          # tsc -> lib/
pnpm test           # jest：插件单测 + 真实 SQLite 集成测试
pnpm lint           # eslint
```

发布时会自动执行 `prepublishOnly`：lint + 100% 覆盖率门禁 + build + `npm pack --dry-run`。
CI 不执行 npm 发布：`.github/workflows/release.yml` 只在 `v*` 标签上校验标签与
`package.json` 版本一致、复核包内容仅 `lib/`；真正的 `npm publish` 由维护者在本地对官方源
手动执行。详见 [CONTRIBUTING.md](CONTRIBUTING.md) §6。

## 许可证

MIT，见 [LICENSE](LICENSE)。
