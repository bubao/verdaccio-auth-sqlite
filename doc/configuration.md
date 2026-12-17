# 配置与 API 参考

`verdaccio-auth-sqlite` 的配置字段、回调协议与导出 API 的完整参考。

## 1. 插件配置（config.yaml）

```yaml
auth:
  auth-sqlite:
    url: file:/opt/verdaccio/data/verdaccio.db
    password_secret: change-me-to-a-long-random-string
```

| 字段 | 必填 | 类型 | 说明 |
| --- | --- | --- | --- |
| `url` | 是 | string | 数据库地址的唯一来源。允许 `file:` 前缀（运行时自动剥离，也可省略）。相对路径以 Verdaccio 进程 cwd 为基准；建议生产用绝对路径。为空或缺失时插件构造即抛错。 |
| `password_secret` | 否 | string | PBKDF2 盐值。留空则明文存储口令（仅限测试环境）。缺省视为 `''`。 |
| `allow_registration` | 否 | boolean | 是否允许远程自助注册（`npm adduser`）。设为 `false` 即锁定注册，此后账号仅能由管理员在本地经 `pnpm user:add` 创建；默认 `true`。 |
| `max_login_failures` | 否 | number | 登录防爆破阈值：同一账号连续认证失败达到该次数后临时锁定。默认 `5`，设为 `0` 关闭。 |
| `lockout_minutes` | 否 | number | 触发锁定后的封禁时长（分钟）。默认 `15`。 |
| `audit_enabled` | 否 | boolean | 是否将认证成败、注册、改密、授权拒绝等事件写入 `audit_events` 表；默认 `true`，写库失败不影响主流程。 |

配置缺失时的行为：构造函数抛出
`[auth-sqlite] missing required config "auth.auth-sqlite.url"`。

打开数据库时自动执行幂等 DDL（`CREATE ... IF NOT EXISTS`），空库无需任何
初始化命令；手工预建可执行 `scripts/init.sql`。

## 2. 环境变量

插件运行时**不读取任何环境变量**——地址只来自 `url` 配置。

仅本地管理命令使用：

| 变量 | 用途 | 消费方 |
| --- | --- | --- |
| `AUTH_SQLITE_PASSWORD_SECRET` | `--secret` 缺省时的 PBKDF2 盐值；须与 config.yaml 的 `password_secret` 一致，否则鉴权复算哈希不匹配 | `scripts/users.mjs` |

## 3. 回调协议

Verdaccio 的认证/授权接口采用 node 风格回调，本插件的回传约定如下。

| 回调 | 成功 | 失败/拒绝 |
| --- | --- | --- |
| `AuthCallback`（`authenticate` / `adduser` / `changePassword`） | `(null, groups)` 分组名数组；`(null, true)` 用于 adduser/changePassword | `(Error, false)` |
| `AuthAccessCallback`（`allow_access` / `allow_publish` / `allow_unpublish`） | `(null, true)` | `(Error, false)` |

- 失败统一为 `getInternalError('error, try again')`（用户不存在时为通用文案，
  不泄露账号是否存在）。
- `adduser` 遇到重名时回传 `getInternalError('user already exists')`。
- `succeed()` 内部把 `true` 适配成 `AuthCallback` 声明的 `string[] | false`
  （运行时事实标准如此），无需调用方关心。

## 4. 错误信息与日志

| 日志消息（节选） | 级别 | 触发条件 |
| --- | --- | --- |
| `@{username} not found` | debug | 认证时账号不存在（不计入失败） |
| `@{username} bad password` | debug | 账号存在但口令不符（累计失败计数） |
| `@{username} is temporarily locked` | warn | 账号处于锁定窗口内 |
| `@{username} locked for N minutes after N failures` | warn | 失败达到阈值，写入锁定截止时间 |
| `authentication failed for @{username}` | error | 认证过程异常 |
| `anonymous access denied for @{pkg}` | warn | 匿名访问被拒 |
| `@{username} is not allowed to access @{pkg}` | warn | 授权未命中 |
| `authorization failed for @{username}` | error | 授权过程异常 |
| `user @{username} already exists` | warn | adduser 重名 |
| `user @{username} created` | info | adduser 成功 |
| `change password rejected for @{username}` | warn | 旧口令校验失败 |
| `failed to create user @{username}` / `failed to change password for @{username}` | error | 写库异常 |
| `registration is disabled, reject @{username}` | warn | 已锁定注册（`allow_registration: false`）时的注册请求 |

所有消息带 `[auth-sqlite]` 前缀。

## 5. 导出的 API

包入口（`src/index.ts`）：

```ts
import AuthSqlitePlugin, { PLUGIN_KEY } from 'verdaccio-auth-sqlite';
import type { AuthPluginPackage } from 'verdaccio-auth-sqlite';
```

| 导出 | 类型 | 说明 |
| --- | --- | --- |
| `default`（`AuthSqlitePlugin`） | class | 实现 `IPluginAuth<CustomConfig>` 的插件类 |
| `PLUGIN_KEY` | `'auth-sqlite'` | 配置中使用的插件键名 |
| `AuthPluginPackage` | type | `PackageAccess & { name?; version?; tag? }`，补齐运行时包描述字段 |

自定义配置类型位于仓库根 `types/index.ts`：

- `AuthSqliteConfig`：`{ url: string; password_secret?: string; allow_registration?: boolean; max_login_failures?: number; lockout_minutes?: number }`
- `CustomConfig`：在 Verdaccio `Config` 基础上声明 `auth['auth-sqlite']`

## 6. 数据模型

表结构 DDL 在 `src/schema.ts`，手工初始化脚本为 `scripts/init.sql`；字段说明见
README「Data model」，部署示例见 `doc/deployment.md`。
