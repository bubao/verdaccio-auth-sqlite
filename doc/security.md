# 安全须知

面向部署与运维人员，说明本插件在口令存储、密钥管理、数据文件保护等方面的
安全边界与建议。

## 1. 口令存储

- 算法：**PBKDF2-HMAC-SHA512**，默认迭代 10000 次（`password_iterations` 可配），
  输出 64 字节（hex）。每个账号使用独立的随机盐，`password_secret` 作为 pepper
  混入全部哈希；哈希以 `v1$<迭代数>$<盐>$<摘要>` 格式存储，校验采用常量时间比较。
- **`password_secret` 留空也会正常哈希**（每账号仍有随机盐），只是所有账号缺少
  统一 pepper，防护强度下降；生产环境建议设置长随机串（≥ 32 字节随机值）。

```
# 生成一个随机 secret 的示例
openssl rand -hex 32
```

- **轮换 `password_secret` 会使所有存量账号失效**（哈希结果改变），轮换前需
  通知用户重置口令。
- 可通过 `password_policy`（最小长度 / 大小写混合 / 数字）统一约束新设口令，
  并通过 `password_max_age_days` 强制定期改密；两项都只影响新增/变更后的口令，
  不会回填或降级既有账号。
- 建议将 secret 放在受限权限的配置文件中（`chmod 600`），或部署系统的密钥
  管理设施；不要提交进版本库。

## 2. SQLite 文件保护

- 数据库文件包含账号与口令哈希，属于敏感数据：
    - 文件权限建议 `chmod 600`，目录 `700`；
    - 备份文件同等级别保护，异地备份注意加密。
- 认证失败统一返回 `error, try again`，不区分"用户不存在"与"口令错误"，避免
  账号枚举。

## 3. 依赖与供应链

- 依赖锁定在 `pnpm-lock.yaml`，安装时启用 supply-chain 校验策略；
- `better-sqlite3` 为原生模块，其安装脚本已在 `pnpm-workspace.yaml` 显式放行；
  若你的环境默认禁用依赖构建脚本，需要手工编译（见部署文档常见问题）；
- 定期更新锁文件中的传递依赖，关注 better-sqlite3 的安全公告。

## 4. 授权模型的安全含义

- **未登记到 `packages` 表的包对所有已认证用户开放**（便于快速开始）；
  一旦某包存在 `packages_access` 记录，则仅命中直授或分组授权的访问被允许。
- 实践建议：对内部敏感包，及时在 `packages` 登记并配置最小化的
  `packages_access`；审计时重点检查"已登记但无授权记录"之外的误放行。
- 多条登记取**并集**：包名同时命中精确登记与 `@scope/*` 通配时，任一登记上的
  直授或分组授权都放行。要收紧某个包必须逐条撤销（`revoke <pkg>` 按登记时的
  模式名匹配）；插件不做隐式收窄，也不会把宿主 ACL 当成覆盖源。
- 宿主 `config.yaml` 顶层的 `packages:` ACL 不是本插件的配置项。@verdaccio/auth
  在本插件返回"拒绝"之后还会用内置默认实现按该 ACL 再判一次（6.11.x 依赖的
  `@verdaccio/auth@8.1.10`、7.x 的 `9.0.0-next-*` 均为这一滚动回落逻辑），命中仍会
  放行。因此授权配置以本插件为准，遗留的顶层 ACL 应在迁移时清空，避免两处规则
  叠加造成"以为已收窄其实被放行"。本插件一旦放行则短路该回落，不会二次询问。
- 所有写操作（`adduser` / `changePassword` / 直接改库）绕过 Verdaccio 的包
  授权体系，数据库文件本身的访问控制即最后一道防线。

## 5. 常见攻击面自查

| 攻击面                 | 本插件的处理                                                                    |
| ---------------------- | ------------------------------------------------------------------------------- |
| SQL 注入               | `SqliteStore` 全部语句使用 `?` 占位符参数化执行，无字符串拼接 SQL               |
| 口令泄露               | 仅存储 PBKDF2 哈希；日志不记录口令/secret                                       |
| 账号枚举               | 认证失败统一文案；日志区分级别仅供管理员排查                                    |
| 传输窃听               | 由 Verdaccio / 反向代理 TLS 负责，插件不自行加密                                |
| 本地文件读取           | 依赖 SQLite 文件与配置文件的操作系统权限                                        |
| 暴力破解               | npm 登录与管理 API 共用连续失败计数 + 临时锁定窗口（见 §9）；仅对存在的账号计数 |
| 弱口令                 | 可选 `password_policy` 在注册/改密时拦截（见 §10）                              |
| 口令长期不轮换         | 可选 `password_max_age_days` 到期拒绝登录，倒逼改密（见 §10）                   |
| 开放注册被滥用         | `allow_registration: false` + 一次性邀请码（见 §11）                            |
| 已删除账号的残留 token | 包级操作实时查库立即拒绝；轻量端点见 §8 说明                                    |

## 6. 管理通道的访问控制

- 本地用户管理命令（`scripts/users.mjs`）仅随源码仓库分发、面向部署管理员；
  不要把它封装为网络服务或开放给普通用户。
- 管理操作基于库内 `users.role` 鉴权：所有命令（含 `list` / `get` 等会暴露
  完整账号清单的只读命令）都需要以某位 **admin** 的身份执行，即提供 `--as <admin>` 并通过其口令哈希与角色校验（等价于一次真实登录）。
- 引导规则：空库时首个 `user:add` 自动创建为 admin，此后无法再以无凭据
  方式增删改账号；若首个 admin 口令丢失，需按应急响应流程直接修库。
- 防锁死：删除或降级系统内最后一名 admin 会被拒绝，避免出现无人能管理的状态。
- 职责分离：`npm adduser` 供用户**远程自助注册**（走插件 `adduser` 回调）；
  查看/重置/删除/授权等管理操作只能经本地管理通道由 admin 执行。
- 需要收紧账号来源时，设置 `allow_registration: false` **锁定注册**：远程注册
  必须携带有效的一次性邀请码（见 §11），本地仍可由管理员经 `pnpm user:add`
  创建账号。

## 7. 应急响应

- 疑似口令库泄露：轮换 `password_secret` 并强制全部用户重置口令
  （`npm adduser` 重新注册）。
- 撤销单个用户：`pnpm user:remove <username>`（自动清理其 `packages_access` / `group_users` / `login_attempts` 关联；若仍是分组拥有者需先移交或删除分组），
  同名账号重建不会继承旧的失败计数与锁定状态。
- 保留近期备份以便溯源。

## 8. npm Token 的生命周期（删除账号 ≠ 立即全面失效）

- Verdaccio 签发的 npm token 是服务端 JWT（由平台密钥签名），验签在 Verdaccio
  内部完成；认证插件接口（`authenticate` / `adduser` / `changePassword` / `allow_*`）**不提供 token 撤销回调**，插件无法主动使旧 token 失效。
- 本插件的授权回调（`allow_access` / `allow_publish` / `allow_unpublish`）每
  次请求都按 token 中的用户名**实时查询数据库**：用户被删除后，其对包的所有
  读写操作会被立即拒绝。
- 仅依赖 token 验签、不查库的轻量端点（如 `npm whoami`）可能仍认可旧 token，
  直至其自然过期。
- 需要**立即全面失效**时：轮换 Verdaccio 的 JWT 签名密钥（会使全部已签发
  token 失效，用户需重新 login）；常规场景依赖上述实时授权查询即可。
- **删除账号时清理 token**：token 实际持久化在 Verdaccio 的
  `<storage>/.token-db.json`（默认 local-storage-legacy，不在本插件的 SQLite
  库中）。使用 `pnpm user:remove <username> --purge-tokens <storage-dir>`
  可在删除账号的同时把该用户名下的 token 记录整条移除（原子写回、无记录时
  安全提示），配合包级实时授权实现完整失效闭环。

## 9. 登录防爆破

- 配置项：`max_login_failures`（默认 5，设为 0 关闭）与 `lockout_minutes`
  （默认 15）。同一账号连续认证失败达到阈值后进入临时锁定，锁定期间即使
  口令正确也会被拒绝；到期后自动恢复。
- 仅对**存在的账号**记录失败：用户不存在时不计数，避免攻击者利用锁定窗口
  探测用户名是否存在。
- 认证成功自动清零计数；失败响应保持统一文案，不向调用方泄露锁定状态；
  锁定事件记入服务端日志供排查。
- npm 登录（`authenticate`）与管理 REST API 的 Basic Auth 校验共用同一套失败计数
  与锁定逻辑：管理口连续失败同样累计，锁定期间即使口令正确也会被拒绝。
- 计数集中存储在 SQLite 的 `login_attempts` 表（非进程内存），多 worker /
  多实例部署下全局生效。

## 10. 密码强度与口令有效期

- `password_policy` 为可选项，仅在配置了对应规则时校验：`min_length`、
  `require_mixed_case`、`require_number`。校验失败会以
  `password does not meet policy: <原因>` 回传（Web UI / npm 客户端可见），
  并在服务端留 warn 日志。
- `password_max_age_days` 从 `users.password_changed_at`（创建或上次改密时间）
  起算；缺省 `0` 关闭。到期后 `authenticate` 直接拒绝并写入 `auth.expired`
  审计事件，用户改密后即可恢复。旧库首次打开时会自动补列并把该列回填为
  各账号的 `created_at`，随后把列默认值重建为 `CURRENT_TIMESTAMP`，与新建库一致。
  库内时间文本（SQLite 产出的无时区 UTC 串）一律按 UTC 解析，避免宿主时区不同
  导致过期判定整体偏移。
- 策略只约束插件内的注册与改密入口；管理员用 `pnpm user:passwd` 重置口令
  不受 `password_policy` 限制（应急通道），请仅在必要时使用。

## 11. 邀请码受控注册

- 适用场景：`allow_registration: false` 时仍需要对外来人员可控开户，而不想
  完全放开自助注册。
- 生命周期：管理员经 `pnpm invite:create` 生成随机码（可加 `--note`、
  `--expires-in <天>`）→ 申请人以 `npm adduser --username <name> --password <邀请码>` 注册 → 服务端原子地把该码标记为已用。
- 每个邀请码只能成功开户一次；过期、已用或并发抢用的请求都会被拒绝
  （并发抢用时刚创建的账号会立即回滚）。
- 邀请码等同于「可直接开户的凭证」：展示列表时注意保护，
  `pnpm invite:list` 仅在本地管理通道由 admin 执行。
- 邀请码在开户成功时就是该账号的**初始口令**：请提醒申请人首次登录后尽快经
  Web UI / `pnpm user:passwd` 改成自己的口令；`password_max_age_days` 等策略
  照常适用。
