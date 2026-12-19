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
| `password_secret` | 否 | string | PBKDF2 pepper，混入每次哈希计算；每个账号另有独立随机盐存于哈希中（`v1$<迭代数>$<盐>$<摘要>`）。可留空（仍会哈希，但所有账号共用同一 pepper），生产环境建议设长随机串。缺省视为 `''`。 |
| `password_iterations` | 否 | number | PBKDF2 迭代次数（工作因子），默认 `10000`；必须为正数，非法值回落默认，超过 `1000000` 会钳到上限（防止误配成天文数字拖慢每次登录）。 |
| `allow_registration` | 否 | boolean | 是否允许远程自助注册（`npm adduser`）。设为 `false` 即锁定注册：此时提交的「口令」必须是有效的一次性邀请码（`pnpm invite:create` 创建），否则一律拒绝；默认 `true`。 |
| `max_login_failures` | 否 | number | 登录防爆破阈值：同一账号连续认证失败达到该次数后临时锁定。默认 `5`，设为 `0` 关闭。 |
| `lockout_minutes` | 否 | number | 触发锁定后的封禁时长（分钟）。默认 `15`。 |
| `audit_enabled` | 否 | boolean | 是否将认证成败、注册、改密、授权拒绝、口令过期等事件写入 `audit_events` 表；默认 `true`，写库失败不影响主流程。 |
| `password_policy` | 否 | object | 密码强度策略，作用于 `adduser` 与 `changePassword`；未配置的项不校验。子字段：`min_length`（number，最小长度）、`require_mixed_case`（boolean，需含大小写字母）、`require_number`（boolean，需含数字）。缺省 `{}`。 |
| `password_max_age_days` | 否 | number | 口令最大有效期（天）；默认 `0` 表示永不过期。超过后登录被拒，需先经 Web UI / 管理命令改密。 |
| `default_policy` | 否 | `'allow' \| 'deny'` | 未命中任何包授权登记（精确名或 `@scope/*` 通配）时的默认策略；默认 `allow`（未登记包对所有已认证用户开放），设为 `deny` 即白名单模式：只有被登记且有授权的包可访问。匿名访问无论该配置一律拒绝。 |
| `locale` | 否 | string | 界面语言：`zh-CN`（默认）或 `en-US`，也可是自定义目录中注册的标签（如 `fr-FR`）。影响插件日志与回传文案，以及本地管理命令的输出（CLI 可用 `--locale` 覆盖）。解析宽容：`zh`、`zh_CN`、`zh-Hans`、`EN-us` 等写法均可识别，无法识别时回落 `zh-CN`。 |
| `locale_dir` | 否 | string | 自定义语言目录；**缺省为进程 cwd 下的 `locales/`**（存在即自动加载，不存在则静默跳过，因此开箱即用无需配置）。显式指定一个不存在的目录仍会抛错。读取其中 `<tag>.json\|.yaml\|.yml\|.js\|.cjs` 并**叠加**到内置目录（未提及的键自动回落内置中文，因此只需写想改的文案；新文件名即新语言）。示例见下方「自定义语言」。 |
| `messages` | 否 | object | 内联覆盖：以点分键直接写在 `auth.auth-sqlite` 配置里，优先级最高（同名键盖过目录文件）。支持嵌套对象写法，运行时扁平化后与目录文件等价合并。 |
| `locale_check` | 否 | string | 自定义键体检：`off`（默认，不检查）/ `warn`（把内置目录之外的未知键以 warn 日志列出，提示拼写或过期键）/ `error`（发现未知键直接构造抛错）。未知键不影响运行（运行时按原样回落），但通常意味着拼错或插件升级后键已改名。 |

密码策略有**两套来源**，各自独立生效、互不读取：插件侧来自上表
`auth.auth-sqlite.password_policy`（config.yaml）；本地管理命令（`pnpm user:add` / `passwd`）来自环境变量 `AUTH_SQLITE_PASSWORD_MIN_LENGTH` / `AUTH_SQLITE_PASSWORD_REQUIRE_MIXED_CASE` / `AUTH_SQLITE_PASSWORD_REQUIRE_NUMBER`
（见 `scripts/users.mjs` 顶部说明与策略构造处）。两者设计为**同值对齐**——若只在
config.yaml 收紧而忘了给管理命令配同名环境变量，管理员通道就能写入弱口令。部署
时应把两组配置视为同一份策略的两个副本并同步修改。

包授权以本插件的 `packages` / `packages_access` 为唯一推荐配置入口。Verdaccio
在本插件返回「拒绝」后还会用 `@verdaccio/auth` 的内置默认实现按顶层
`packages:` ACL 再判一次（6.11.x 依赖的 `@verdaccio/auth@8.1.10` 与 7.x 的
`9.0.0-next-*` 均为该滚动回落逻辑），命中仍会放行；本插件一旦放行则短路该回落。
遗留的顶层 ACL 应在迁移时清空，避免两处规则叠加。多条登记取并集，收窄某个包
只能逐条撤销（`revoke` 按登记时的模式名匹配），详见 doc/deployment.md 与
doc/security.md。

配置缺失时的行为：构造函数抛出
`[auth-sqlite] 缺少必需配置 "auth.auth-sqlite.url"`（`locale: en-US` 时为英文）。
`locale_dir` 无法读取或文件内容非法时构造抛错（消息同样按 `locale` 渲染）；
注意只有**显式配置**的目录缺失才抛错，缺省的 `locales/` 不存在是正常情况。

数值字段（`password_iterations`、`max_login_failures`、`lockout_minutes`、
`password_max_age_days`）统一做归一化：数字或可解析的数字字符串都接受，小数按整数
部分截断，负数抬底为 `0`，空串与非数字回落各自默认值。这样 YAML 里写成
`lockout_minutes: "15"`（带引号）也不会让锁定 / 过期策略静默失效。

### 管理 API 挂载

`/admin-sqlite` 下的管理 REST API（用户、分组、授权、审计等界面）由 middleware
段控制，缺省挂载：

```yaml
middlewares:
    auth-sqlite:
        enabled: true # 设为 false 完全关闭管理 HTTP 面；认证/授权不受影响
```

自有键 `auth.auth-sqlite.middleware_enabled` 优先于上述配置（未配置时回落
`middlewares` 段）。该开关只决定挂载与否，不改变数据库与认证行为。

### 自定义语言

最简单的方式是约定目录：在 **Verdaccio 进程 cwd** 下放一个 `locales/` 目录，
插件启动时若发现它就自动加载（无需任何配置；目录不存在也不报错）。仓库自带的
`locales/README.md` 是一份说明，其余语言文件用 YAML 写起来最顺手：

```yaml
# locales/fr-FR.yaml
error:
    generic: 'Une erreur est survenue, réessayez plus tard'
cli:
    error:
        limit_positive: 'limit doit être un entier positif'
```

等价写法（JSON / 点分键 / 嵌套对象可任意混用，运行时统一扁平化）：

```json
// locales/fr-FR.json
{ "error.generic": "Une erreur est survenue, réessayez plus tard" }
```

- 文件名（不含扩展名）即语言标签：上例可被 `locale: fr-FR` 引用；
  文件名大小写不敏感匹配。
- 支持 `.json`、`.yaml`、`.yml`、以及 CJS 模块 `.js`/`.cjs`
  （`module.exports = { ... }`，也支持 `exports.default`）。YAML 与 JSON 内容都
  接受点分键或嵌套对象两种形态。
- 同名文件的多个键合并；不同文件同标签时按文件名排序依次叠加，后加载者生效。
- 未出现在自定义文件中的键回落内置中文（再回落键名），因此最小改写只需一行。
- `.js/.cjs` 文件以 `require` 方式加载执行，属**信任边界**：只指向你信任的目录，
  其代码权限等同于插件进程本身。
- 目录之外还可以用 `messages` 内联覆盖（写在 config.yaml 里，优先级最高），
  或用编程式 API 注册。
- 新语言文件也可以放在别处：显式配 `locale_dir: /path/to/locales`
  （CLI 对应 `--locale-dir` / `AUTH_SQLITE_LOCALE_DIR`）。
- 注意：约定目录缺省是 `./locales`（相对 Verdaccio 进程 cwd）；npm 安装场景下
  cwd 通常是运行 `verdaccio` 的目录，不是插件包内部目录——此时请显式指定
  `locale_dir`。

写完可用仓库自带脚本体检（用法详见 `locales/README.md`）：

```bash
pnpm locale:check ./locales --strict   # 未知键或缺键则退出码 1
pnpm locale:dump fr-FR                  # 导出某语言合并后的全量文案为 JSON
```

未知键（内置目录里不存在的键）不会阻断运行，但往往意味着拼写错误或插件升级后
键已改名；可在 config.yaml 打开 `locale_check: warn|error` 让插件在启动时
逐条列出或直接拒绝。

也开放编程式扩展：`import { registerLocale, loadLocaleDir, availableLocales, createMessageCatalog } from 'verdaccio-auth-sqlite'`。

打开数据库时自动执行幂等 DDL（`CREATE ... IF NOT EXISTS`），空库无需任何
初始化命令；手工预建可执行 `scripts/init.sql`。

## 2. 环境变量

插件运行时**不读取任何环境变量**——地址只来自 `url` 配置。

仅本地管理命令使用：

| 变量 | 用途 | 消费方 |
| --- | --- | --- |
| `AUTH_SQLITE_PASSWORD_SECRET` | `--secret` 缺省时的 PBKDF2 pepper（与每账号随机盐一同参与哈希）；须与 config.yaml 的 `password_secret` 一致，否则鉴权复算哈希不匹配 | `scripts/users.mjs` |
| `AUTH_SQLITE_LOCALE` | CLI 界面语言缺省值（`zh-CN` / `en-US` 或已注册的自定义标签）；命令行 `--locale` 优先级更高 | `scripts/users.mjs` |
| `AUTH_SQLITE_LOCALE_DIR` | CLI 自定义语言目录（缺省同插件：cwd 下 `locales/`，存在才加载）；命令行 `--locale-dir` 优先级更高 | `scripts/users.mjs`、`scripts/locale.mjs` |

## 3. 回调协议

Verdaccio 的认证/授权接口采用 node 风格回调，本插件的回传约定如下。

| 回调 | 成功 | 失败/拒绝 |
| --- | --- | --- |
| `AuthCallback`（`authenticate`） | `(null, groups)` 分组名数组 | `(Error, false)` |
| `AuthCallback`（`adduser` / `changePassword`） | `(null, [])` 空数组即成功（运行时按 truthiness 判定） | `(Error, false)` |
| `AuthAccessCallback`（`allow_access` / `allow_publish` / `allow_unpublish`） | `(null, true)` | `(Error, false)` |

- 失败文案随 `locale` 切换（下表为 `en-US`，默认 `zh-CN` 为对应中文，例如
  `出错了，请稍后重试`、`用户已存在`、`注册功能已关闭`、`密码不符合策略：<原因>`）。
- 失败统一为通用错误文案（用户不存在时也不泄露账号是否存在）。
- `adduser` 遇到重名时回传「用户已存在」类文案；
  `allow_registration: false` 且无有效邀请码时回传「注册功能已关闭」。
- 口令不满足策略时回传「密码不符合策略：<原因>」，原因项同样按语言渲染
  （`长度至少 N 位` / `需同时包含大写和小写字母` / `需包含至少一位数字`）；
  口令已过期时回传「密码已过期，请修改密码后重试」。
- `succeed()` 按 `AuthCallback` 的真实签名回传空数组 `(null, [])`（不再伪造
  `true`）；对 adduser / changePassword 而言，空分组数组即代表成功。

## 4. 错误信息与日志

下表为 `en-US` 示例（默认 `zh-CN`，可通过 `locale` 切换）；所有消息带
`[auth-sqlite]` 前缀，占位符（`@{username}`、`{minutes}` 等）在运行时替换。

| 日志消息（en-US，节选） | 级别 | 触发条件 |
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
| `password rejected by policy for @{username}` | warn | `adduser` / `changePassword` 的口令未通过 `password_policy` |
| `@{username} password expired` | warn | 口令超过 `password_max_age_days`，登录被拒 |
| `invite code raced` | warn | 并发下邀请码被抢先消费，已回滚新建账号 |
| `failed to create user @{username}` / `failed to change password for @{username}` | error | 写库异常 |
| `registration is disabled, reject @{username}` | warn | 已锁定注册（`allow_registration: false`）时的注册请求 |

所有消息带 `[auth-sqlite]` 前缀，并按 `locale` 渲染为对应语言。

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
| `registerLocale(tag, messages, opts?)` | function | 注册/更新一种语言（`opts.extend` 为叠加模式） |
| `loadLocaleDir(dir)` | function | 从目录加载 `<tag>.json\|.yaml\|.yml\|.js\|.cjs`，返回加载的标签列表 |
| `flattenMessages(value)` | function | 把嵌套对象扁平化为点分键消息表（等价写法互转） |
| `unknownMessageKeys(messages)` | function | 列出相对内置中文基准键集合的未知键（供 `locale_check` / CLI 复用） |
| `DEFAULT_LOCALE_DIR` | `'locales'` | 约定语言目录名（相对进程 cwd；存在才加载） |
| `createMessageCatalog()` | function | 创建独立的消息目录实例（插件与 CLI 各持一份；`.table(tag)` / `.all()` / `.register()` / `.resolve()`） |
| `availableLocales()` | function | 已注册语言标签（含内置 zh-CN / en-US） |
| `normalizeLocale(value)` / `createTranslator(locale)` | function | 标签归一化 / 创建翻译函数（缺键回落内置中文） |

自定义配置类型位于仓库根 `types/index.ts`：

- `AuthSqliteConfig`：`{ url: string; password_secret?: string; password_iterations?: number; allow_registration?: boolean; max_login_failures?: number; lockout_minutes?: number; audit_enabled?: boolean; password_policy?: {...}; password_max_age_days?: number; default_policy?: 'allow' | 'deny'; middleware_enabled?: boolean; locale?: string; locale_dir?: string; messages?: Record<string, unknown>; locale_check?: 'off' | 'warn' | 'error' }`
- `CustomConfig`：在 Verdaccio `Config` 基础上声明 `auth['auth-sqlite']`

## 6. 数据模型

表结构 DDL 在 `src/schema/`（`tables/*.ts` + `indexes.ts`），手工初始化脚本为
`scripts/init.sql`；字段说明见 README「Data model」，部署示例见 `doc/deployment.md`。
