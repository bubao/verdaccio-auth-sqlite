# Changelog

本项目所有重要变更将记录于此，格式参照 [Keep a Changelog](https://keepachangelog.com/zh-CN/)。

## [Unreleased]

> 尚未发布到 npm：以下为首次发布（计划版本 `0.0.1`，与 `package.json` 一致）之前的
> 全部变更。首次发布后，本节内容改为带日期的 `## [0.0.1] - YYYY-MM-DD` 段。

### 新增

- **管理台内建于本包**：浏览器管理台改由插件中间件挂在 `/admin-sqlite/`（REST API 在
  `/admin-sqlite/api`），不再依赖 `verdaccio-theme-auth-sqlite` 主题包，也不占用
  `theme` 槽位——默认 `@verdaccio/ui-theme` 原样保留，两个界面并存。
- **账号禁用（可逆）**：`pnpm user:disable <username> --as <admin>` 一键停用账号，
  期间该账号的 npm 登录与管理接口调用一律被拒（不计失败、不触发锁定），授权 /
  分组 / 审计记录全部保留；`user:enable` 即时恢复。最后一名处于启用状态的管理员
  受保护，不会被禁用到全员失去管理入口。管理 REST API 同步提供
  `POST /admin-sqlite/api/users/<username>/disable|enable`，用户列表与新建响应
  均带 `disabled_at` 字段。
- **备份可一键恢复**：新增 `pnpm db:restore <source>`，把 `db:backup` 生成的快照
  恢复到 `--db` 指定的库——先只读校验 `PRAGMA integrity_check`（不通过即中止），
  再用同目录临时文件原子替换目标；覆盖既有库需 `--force` 与管理员凭据，目标残留
  `-wal`/`-shm`（服务未停）会被拒绝。`doc/deployment.md` 附完整「停服—备份—丢失—
  恢复—冒烟」演练脚本。
- **包授权支持 scope 通配与白名单模式**：`pnpm grant '@myorg/*' user:<u>|group:<g>`
  一次授权即覆盖 `@myorg` 下所有包（无需逐包登记，精确登记与通配登记取并集）；
  新增配置 `default_policy: 'deny'` 把「未登记包默认放行」翻转为白名单——只有被
  登记且有授权的包可访问，缺省仍为 `allow` 保持向后兼容。
- **发布流程落档**：`.github/workflows/release.yml` 只在 `v*` 标签上校验标签版本与
  `package.json` 一致、复核发布包内容仅含 `lib/`；CI 不执行 npm 发布，改由维护者在本地
  用官方源手动 `npm publish`（见 CONTRIBUTING §6）。
- **新增迁移指南**：`doc/migration.md` 覆盖从 `verdaccio-sqlite`（PBKDF2 参数一致，
  账号口令可原样导入）、htpasswd / 官方 `@verdaccio/auth`（bcrypt 等哈希需重置口令）
  迁入的完整步骤——`user:import` 数据形状、分组与包授权重建、停机窗口、双插件灰度与
  回滚口径，以及迁移后检查清单；README 文档表已建索引。
- **供应链与性能基线落档**：CI 增加生产依赖安全审计（`pnpm audit --prod`，走官方
  源）；新增 `doc/benchmarks.md` 记录本机实测——认证约 460–481 ops/s（瓶颈是
  PBKDF2 的 ~2 ms，审计写入仅 ~21 µs/次）、授权判定约 87k ops/s、关键 SQL 查询
  计划逐条解读（账号/分组/授权均走索引）。
- **真实 Verdaccio 端到端冒烟**：`examples/e2e/run.mjs` 在系统临时目录安装指定版本
  Verdaccio，symlink 挂载插件，覆盖注册、Bearer 认证、npm publish/view、
  未登记包读取口径、管理 API 匿名 / 普通用户 / 管理员三类身份与管理台静态资源；
  CI 增加独立 job，矩阵为 Verdaccio 6.11.5 / 7.2.0。
- **支持矩阵文档化**：README 环境要求写明 Verdaccio 6.x / 7.x，`doc/deployment.md`
  增补 e2e 小节。
- **`password_iterations` 配置**：可调整 PBKDF2 迭代次数（默认 `10000`），非法值回落默认。
- **管理 API 独立开关**：`middlewares.auth-sqlite.enabled`（默认开启）可单独关闭
  `/admin-sqlite` HTTP 面而不影响认证；`auth.auth-sqlite.middleware_enabled` 优先。
- **授权目标统一校验**：`grant` / `revoke` 与管理 API 共用同一套 `user:<名字>` / `group:<名字>` 解析，目标不存在时直接报错且不留幽灵包记录。
- **登录防爆破**：`login_attempts` 持久化失败计数与锁定截止；`max_login_failures`
  （默认 5，设 0 关闭）/ `lockout_minutes`（默认 15）。仅对存在的账号计数，成功即清零，
  统一错误文案。
- **审计事件表 `audit_events`**：记录认证成败、锁定、注册、改密、授权拒绝；
  `audit_enabled` 默认开，写库失败不影响主流程；CLI `audit:list / audit:export / audit:prune`。
- **分组与包授权 CLI**：`group:add / rename / remove / list / members / add-member / remove-member`、`grant <pkg> user:<u>|group:<g>`、`revoke`、`pkg:list`；删除分组
  显式清理授权行，`groups.name` 唯一索引。
- **`pnpm db:backup <target> [--force]` 在线热备**：基于 `VACUUM INTO` 的一致性快照，
  不阻塞读写；`--force` 先写同目录临时文件再替换，中途失败保留旧备份。
- **密码强度策略 `password_policy`**：`min_length` / `require_mixed_case` / `require_number` 全部可选、未配置不校验；插件回调与本地 CLI 共用实现。
- **口令有效期 `password_max_age_days`**（默认 `0` 关闭）：过期登录被拒并写
  `auth.expired`；旧库自动补列并回填 `created_at`（幂等迁移）。
- **`pnpm security:status`**：列出有失败计数或仍在锁定窗口内的账号及剩余分钟。
- **`pnpm tokens:list <username> --storage <dir>`**：只读解析 `.token-db.json` 中的
  npm token。
- **邀请码受控注册**：`invites` 表与 `invite:create / invite:list / invite:revoke`；
  `allow_registration: false` 时 `npm adduser` 须提交未使用且未过期的邀请码，开户原子
  标记已用，并发抢用回滚账号。
- **国际化（i18n，可扩展）**：插件与 CLI 共用消息目录（`src/i18n/`），内置 `zh-CN`
  （默认）/ `en-US`；标签解析宽容，无法识别回落 `zh-CN`。
- **自定义文案配置更顺手**：在 Verdaccio 进程 cwd 下放一个 `locales/` 目录即被自动
  加载（无需配置），语言文件支持 YAML/JSON（点分键或嵌套对象等价）与 CJS；另可在
  config.yaml 用 `messages` 内联覆盖、`locale_check: warn|error` 体检未知键，仓库自带
  `pnpm locale:dump` / `pnpm locale:check` 两个文案工具。
- **用户导入/导出**：`user:export [--out file]`、`user:import <file|-> [--on-duplicate error|skip|overwrite]`；导出含哈希，按敏感数据保管。
- **删除账号清理 token**：`user:remove <username> --purge-tokens <storage-dir>` 原子
  移除 `.token-db.json` 中该用户的 token。
- **Docker Compose 模板**：`examples/`（端口 4873，SQLite named volume）。
- **GitHub Actions CI**：Node 20/22/24 矩阵执行生产依赖审计 + lint + format + 100% 覆盖率 + build + 包内容检查；独立 e2e job 覆盖 Verdaccio 6.11.5 / 7.2.0。
- **上游同步脚本** `scripts/sync-upstream.mjs`：只读对比本地与上游版本差，支持
  `--json`、`--fail-on-diff`。
- `package.json` 补齐全部命令入口。

### 变更

- **数据层切换为 better-sqlite3 直连**：数据库地址回归唯一来源（`url`），打开时自动
  执行幂等 DDL，空库免初始化；移除 `DATABASE_URL` / `.env` / Prisma 生成与迁移流程。
- **口令存储升级**：每账号独立随机盐 + PBKDF2 pepper（`v1$<迭代数>$<盐>$<摘要>`），
  常量时间比较；不配 `password_secret` 也始终哈希，旧版哈希与历史明文仍可登录。
- **SQLite 连接**：WAL + `busy_timeout=5000` + `synchronous=NORMAL` + `foreign_keys=ON`。
- **构建产物卫生**：`pnpm build` 先清空 `lib/`；npm 包不含测试代码；`scripts/init.sql`
  由源码 DDL 生成并有漂移校验。
- **i18n 实例隔离**：插件与 CLI 各持独立消息目录实例，自定义语言互不影响；CLI 报错
  统一走 i18n（lib 编译产物加载失败等提示同样纳入，i18n 模块自身不可用时保留固定中文
  兜底）。
- **依赖与工具链**：TypeScript 6、Jest 30、ESLint 10（flat config）、pnpm；Node 引擎
  要求 `^20.19 || ^22.12 || >=24`。
- 包入口新增 `exports`（types/require/import）；`prepublishOnly` 串起 lint + 覆盖率 + build + `npm pack --dry-run`；管理命令全面改用异步 fs API；双 README、配置参考、
  安全须知与部署文档齐备。

### 修复

- **Verdaccio 7 管理 API 认证失效**：v7 默认 `security.api` 只接受 Bearer，Basic
  在登录端点之外会被 `@verdaccio/auth` 直接拒绝；管理 API 现接受宿主已验证身份
  `req.remote_user`，admin-ui 改为先用 npm 登录端点换 token、再以 Bearer 调 API。
- 空分组账号认证兜底（`[user.username]`），不再因分组为空而认证失败。
- 管理 API 授权拒绝状态码由 500 收敛为 401（未认证）/ 403（角色不足）。
- 认证失败统一返回 `error, try again`，不区分用户不存在与口令错误。
- 授权规则明确：未登记包按 `default_policy`（缺省 `allow`）处理；存在授权记录时仅
  用户直授或分组命中放行，匿名一律拒绝。
- 同名包重复登记不再累积幽灵数据（`scope` 为空的包真正幂等，旧库自动合并历史重复行）。
- 分组授权不再被静默丢弃：拥有者已有同包直授权限时，授予其所属分组不再失效无提示。
- 管理 API `POST /api/users` 不再回传口令哈希。
- 删除账号时一并清理登录失败计数与锁定窗口，同名重建不继承锁定状态。
- 远程注册（`adduser`）角色由历史的 `root` 收紧为 `user`（最小权限），库内既有 `root`
  仍按管理员对待。
