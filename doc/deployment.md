# 部署教程

本文介绍如何在 Verdaccio 私有仓库中部署 `verdaccio-auth-sqlite`，涵盖环境准备、
配置、数据库就绪方式、账号授权、验证与备份。

## 1. 环境要求

- Node.js `^20.19 || ^22.12 || >=24`（工具链基线，不支持 Node 18）
- pnpm（源码部署需要，可执行用户管理 CLI）；通过 npm 包使用时只需要 npm
- C/C++ 工具链（仅在需要从源码编译 `better-sqlite3` 时）：Linux 安装
  `python3 make g++`，macOS 安装 Xcode Command Line Tools。多数平台会直接
  下载预编译二进制，可忽略
- Verdaccio 6.x 或 7.x（插件按 `@verdaccio/types` 10.x 构建，CI 实测 6.11.5 / 7.2.0）

## 2. 选择部署形态

**形态 A：源码部署（推荐，可使用管理 CLI）**
仓库自带用户管理命令（`pnpm user:*`），可直接建号、改密、授予/撤销管理员。
数据库地址以 verdaccio 配置里的 `url` 为唯一来源。

**形态 B：npm 包部署**
只安装发布产物（包内只有 `lib/`），不含管理 CLI。账号由用户经 `npm adduser`
自助注册（注册的一律是普通用户 `user`）。

两种形态下，插件都被 Verdaccio 以包名 `verdaccio-auth-sqlite` 解析，
只要它出现在 Verdaccio 进程能访问的 `node_modules` 中即可（与 `config.yaml`
同级的本地安装，或全局安装）。

## 3. 配置 Verdaccio

编辑 Verdaccio 的 `config.yaml`：

```yaml
storage: ./storage
web:
    title: My Private Registry
plugins: ./plugins # Verdaccio 6/7 的默认插件目录（本地安装时可忽略该行）

auth:
    auth-sqlite:
        url: file:/opt/verdaccio/data/verdaccio.db
        password_secret: please-change-me-to-a-long-random-string
        # 可选：密码强度与有效期（不配置即不校验 / 永不过期）
        # password_policy:
        #   min_length: 10
        #   require_mixed_case: true
        #   require_number: true
        # password_max_age_days: 90

uplinks:
    npmjs:
        url: https://registry.npmjs.org/
packages:
    '@*/*':
        access: $all
        publish: $authenticated
    '**':
        access: $all
        publish: $authenticated
```

要点：

- `url`：SQLite 文件位置，**数据库地址的唯一来源**。`file:` 前缀可省略
  （内部自动剥离）。**相对路径以 Verdaccio 进程的当前工作目录为基准**；
  生产环境建议写绝对路径。
- `password_secret`：PBKDF2 pepper（每账号另有独立随机盐），请使用长随机串并
  妥善保管；更换它会导致所有存量口令校验失败（需重置）。
- `password_iterations`：PBKDF2 迭代次数（默认 `10000`），必须为正整数。
- `password_policy` / `password_max_age_days`：可选的密码强度策略与口令有效期，
  详见 `doc/configuration.md` 与 `doc/security.md` §10。
- `middlewares.auth-sqlite.enabled`（默认 `true`）控制 `/admin-sqlite` 管理 API
  是否挂载；认证本身不受影响，`auth.auth-sqlite.middleware_enabled` 优先。
- 确保数据目录存在且 Verdaccio 进程有读写权限。
- **无需任何初始化命令**：插件启动打开数据库时自动执行幂等 DDL，空文件立即
  就绪；没有 `DATABASE_URL`、`.env` 或迁移步骤。

## 4. 验证部署

启动 Verdaccio（保持配置无误应无认证相关报错）：

```bash
verdaccio --config ./config.yaml
```

另开终端做冒烟测试：

```bash
# 注册首个用户（触发插件的 adduser，写入 users 表）
npm adduser --registry http://localhost:4873

# 登录校验（触发 authenticate）
npm login --registry http://localhost:4873

# 发布/拉取验证授权（触发 allow_publish / allow_access）
npm publish --registry http://localhost:4873
npm view <your-package> --registry http://localhost:4873
```

`npm adduser` 成功即说明建表、`users` 写入与 PBKDF2 存储链路正常。
注意：远程注册的用户角色为普通用户 `user`；如需管理员账号，请使用形态 A
的管理 CLI 创建。

### 端到端回归用例（源码仓库）

`examples/e2e/run.mjs` 是真实宿主冒烟：在系统临时目录安装指定版本 Verdaccio，用
symlink 挂载本仓库插件，生成最小配置启动服务后依次验证注册、Bearer 认证、
npm publish/view、未登记包读取口径、管理 API 匿名/普通用户/管理员三类身份，
以及 `/admin-sqlite/` 管理台静态资源与默认 Web UI 的共存。

```bash
pnpm build                                              # 生成 lib/（脚本也会自动构建）
node examples/e2e/run.mjs --verdaccio 6.11.5            # Verdaccio 6
node examples/e2e/run.mjs --verdaccio 7.2.0             # Verdaccio 7
node examples/e2e/run.mjs --verdaccio 7.2.0 --keep      # 保留临时目录与服务日志
E2E_DEBUG=verdaccio:auth:utils node examples/e2e/run.mjs  # 打开宿主认证调试日志
```

可用环境变量：`E2E_VERDACCIO_VERSION`（等价于 `--verdaccio`）、`E2E_NPM_REGISTRY`
（npm install 源）。
用例覆盖的认证差异：Verdaccio 7 起默认安全策略只接受 Bearer，Basic 在登录端点之外会
被 `@verdaccio/auth` 拒绝；因此管理 API 统一用 npm 登录端点换取的 token 访问，这也正是
Web 管理台的链路。CI 用 6.11.5 / 7.2.0 两个矩阵跑同一套用例。

## 5. 手动初始化数据库（可选）

通常不需要——打开数据库即自动建表。仅在需要提前建表（审计、只读副本初始化、
禁用插件自动建表的环境）时，在目标 SQLite 文件上执行 `scripts/init.sql`
（由构建产物从 `src/schema/` 的 `SCHEMA_SQL` + `PARTIAL_INDEX_SQL` 生成，
仓库内有漂移校验用例保证与源码一致）：

```bash
sqlite3 /var/lib/verdaccio/data/verdaccio.db < scripts/init.sql
```

## 6. 账号与授权管理（形态 A）

- **用户管理（推荐）**：仓库自带管理命令，直接读写同一个 SQLite 库，与插件
  共用同一套 PBKDF2 哈希与 SQL 逻辑，可脚本化：

    | 命令 | 作用 |
    | --- | --- |
    | `pnpm user:add <username> [--role admin\|user]` | 创建用户（口令交互输入或 `--password`） |
    | `pnpm user:list` | 列出全部用户 |
    | `pnpm user:get <username>` | 查看用户详情与所属分组 |
    | `pnpm user:passwd <username>` | 重置口令（管理员操作，无需旧口令） |
    | `pnpm user:set-role <username> <admin\|user>` | 授予/撤销管理员 |
    | `pnpm user:disable <username>` | 禁用账号（禁止其登录与管理操作） |
    | `pnpm user:enable <username>` | 恢复已禁用的账号 |
    | `pnpm user:remove <username> [--force] [--purge-tokens <dir>]` | 删除用户及其授权记录（默认交互确认）；`--purge-tokens` 同步清除 `<dir>/.token-db.json` 中该用户的 token |

    ```bash
    export AUTH_SQLITE_PASSWORD_SECRET=$(openssl rand -hex 32)   # 盐值走环境变量
    pnpm user:add alice --db file:./data/verdaccio.db          # 空库首个用户自动成为 admin
    pnpm user:list  --db file:./data/verdaccio.db --as alice   # 交互校验 alice 的管理员口令
    ```

    说明：口令交互输入时不回显且需两次确认，避免留在 shell 历史；删除用户前
    会清理其 `packages_access` / `group_users` / `login_attempts` 关联，
    若该用户仍是某些分组的拥有者则拒绝删除（需先移交或删除分组）。
    npm token 由 Verdaccio 存储在 `<storage>/.token-db.json`（不在本插件库中），
    删除账号后旧 token 仍可通过验签；如需一并失效，追加
    `--purge-tokens <storage-dir>` 直接清除该用户的 token 记录（见
    `doc/security.md` §8）。

    界面语言：插件按 `auth.auth-sqlite.locale`（默认 `zh-CN`）输出日志与回传文案；
    管理命令的全部消息走同一份 i18n 目录，可用 `--locale <tag>` 或
    `AUTH_SQLITE_LOCALE` 临时切换（优先级：命令行 > 环境变量 > `zh-CN`）。
    需要新增语言或改写文案时，在进程 cwd 下放一个 `locales/` 目录即可被自动发现
    （也支持显式 `locale_dir` / `--locale-dir`），读取 `<tag>.json|.yaml|.yml|.js|.cjs`
    叠加到内置目录，缺省键自动回落中文；YAML 与点分键 JSON、嵌套对象写法等价。
    可在 config.yaml 打开 `locale_check: warn|error` 让启动时列出（或拒绝）未知键，
    源码仓库内用 `pnpm locale:check ./locales --strict` / `pnpm locale:dump <tag>` 体检与导出。

    权限模型（基于库内 `users.role`）：

    - `admin`（及历史默认值 `root`）为管理员，其余为普通用户；
    - 数据库为空时，第一个 `user:add` 自动把该用户设为 `admin`（bootstrap）；
    - 此后所有命令都需以管理员身份执行：`--as <admin>` 指定身份，校验其
      口令哈希与角色（非 TTY 环境可用 `--admin-password` 自动化）；
    - 管理员可经 `user:set-role` 授予/撤销他人 `admin`；系统始终保留至少
      一名管理员——删除或降级最后一名 admin 会被拒绝。

    ```bash
    pnpm user:set-role bob admin --db file:./data/verdaccio.db --as alice
    pnpm user:remove bob --force --db file:./data/verdaccio.db --as alice
    ```

    **账号禁用**：`user:disable` 在 `users.disabled_at` 写入时间戳（可空列，
    `NULL` 表示启用），随后该账号的 npm 登录与管理 API 调用都会被拒绝
    （认证回 `error.account_disabled` / 管理接口回 403），且不会消耗失败计数
    或触发锁定；`user:enable` 清除标记即可恢复。与删除不同，禁用保留账号的
    授权、分组与审计记录，可随时回滚。最后一名处于启用状态的管理员同样受
    保护（`countEnabledAdmins() <= 1` 时拒绝禁用），避免全员失去管理入口。
    管理 REST API 提供对应端点 `POST /admin-sqlite/api/users/<username>/disable`
    与 `.../enable`（响应体含 `disabled_at`），`GET /api/users` 列表与
    `POST /api/users` 的返回都带该字段，Web UI 与控制台可直接呈现。

    远程用户注册不走本工具，仍由 `npm adduser` 触发插件 `adduser` 回调完成。

    如需彻底关闭自助注册，可在 config 中设置 `allow_registration: false`
    （此时 `npm adduser` 一律被拒绝），新用户统一由管理员经 `user:add` 创建。

- **备选：`npm adduser`**：同样能触发插件的 `adduser` 回调完成注册，但它依赖
  npm 客户端的交互式行为、不同 npm 版本提示不一致，且不适合批量/自动化初始化，
  因此只作为没有源码仓库时的兜底手段。
- **分组与授权**：同样由管理命令维护（无需手写 SQL）：

    | 命令 | 作用 |
    | --- | --- |
    | `pnpm group:add <name> [--owner <username>]` | 新建分组（缺省由 `--as` 的管理员拥有） |
    | `pnpm group:rename <old> <new>` | 重命名分组 |
    | `pnpm group:remove <name> [--force]` | 删除分组及其成员、授权关联 |
    | `pnpm group:list` | 列出全部分组 |
    | `pnpm group:members <name>` | 列出分组成员 |
    | `pnpm group:add-member <group> <username>` / `group:remove-member ...` | 增删分组成员 |
    | `pnpm grant <pkg> user:<u>\|group:<g>` | 授予用户/分组对某包的访问权（同时登记该包；`<pkg>` 支持 `@scope/*` 通配，一次覆盖整个 scope） |
    | `pnpm revoke <pkg> user:<u>\|group:<g>` | 撤销授权 |
    | `pnpm pkg:list [package]` | 查看包授权明细 |

    ```bash
    pnpm group:add team-a --db file:./data/verdaccio.db --as alice
    pnpm group:add-member team-a bob --db file:./data/verdaccio.db --as alice
    pnpm grant internal-pkg group:team-a --db file:./data/verdaccio.db --as alice
    pnpm grant '@myorg/*' group:team-a --db file:./data/verdaccio.db --as alice
    pnpm pkg:list --db file:./data/verdaccio.db --as alice
    ```

    授权规则：包名命中某条登记（精确包名，或形如 `@scope/*` 的通配模式）且该登记
    有 `packages_access` 记录时，需要用户直授或所属分组命中；同时命中多条登记时
    取并集（任一命中即放行）。要让 scope 内个别包收紧，只能逐包撤销或改授——例如
    `revoke '@myorg/*' user:bob` 后再对保留包名单独 `grant`；插件不做隐式收窄。
    撤销通配授权时使用登记时的模式名（如 `revoke '@myorg/*' ...`），按具体包名撤销不会命中通配登记。没有任何「带授权的登记」
    命中时按配置
    `default_policy` 处理——缺省 `allow` 对所有已认证用户开放；设为 `deny` 即成
    白名单模式，未登记包一律拒绝。删除分组会同时删除以该组名义的授权行（不会转成
    组拥有者的直授）。匿名访问与 `default_policy` 无关，一律拒绝。

- **审计日志**：`audit_events` 表记录认证成败、注册、改密、授权拒绝等事件，
  可用 `pnpm audit:list [limit] --as <admin>` 查询（见 config 的
  `audit_enabled`，默认开启）。

    | 命令                                                  | 作用                                              |
    | ----------------------------------------------------- | ------------------------------------------------- |
    | `pnpm audit:list [limit]`                             | 查看最近事件（默认 50 条，倒序）                  |
    | `pnpm audit:export [--format json\|csv] [--out file]` | 导出全量审计（默认输出到 stdout；`--out` 写文件） |
    | `pnpm audit:prune --before YYYY-MM-DD`                | 清理早于该日的事件（当天保留），返回删除条数      |

- **备份与安全**：

    | 命令 | 作用 |
    | --- | --- |
    | `pnpm db:backup <target> [--force]` | 在线热备（`VACUUM INTO`）到目标文件；目标已存在时报错，`--force` 先写同目录临时文件、成功后再原子替换旧备份 |
    | `pnpm db:restore <source> [--force]` | 从备份恢复到 `--db` 指定的库：先只读执行 `PRAGMA integrity_check`，通过后以同目录临时文件整体替换目标；覆盖既有目标必须 `--force` |
    | `pnpm security:status` | 列出有失败计数或仍在锁定窗口内的账号及剩余分钟数 |
    | `pnpm tokens:list <username> --storage <dir>` | 只读查看该用户名下持久化在 `<dir>/.token-db.json` 中的 npm token |

- **邀请码受控注册**（`allow_registration: false` 时替代完全封闭的开户方式）：

    | 命令                                                   | 作用                             |
    | ------------------------------------------------------ | -------------------------------- |
    | `pnpm invite:create [--note text] [--expires-in days]` | 生成一次性邀请码（缺省永久有效） |
    | `pnpm invite:list`                                     | 列出全部邀请码及状态/过期时间    |
    | `pnpm invite:revoke <code>`                            | 撤销（删除）邀请码               |

    ```bash
    pnpm invite:create --note "外包入驻" --expires-in 7 --db file:./data/verdaccio.db --as alice
    # 申请人执行：npm adduser --username carol --password <邀请码>
    ```

    邀请码在开户成功时就是该账号的初始口令，建议提醒申请人首次登录后尽快经
    Web UI 或 `pnpm user:passwd` 改成自己的口令。

    详细安全边界见 `doc/security.md` §11。

## 7. 备份

数据库是单个 SQLite 文件，可直接备份；推荐使用 SQLite 在线备份以保证一致性：

```bash
# 方式一：管理 CLI（VACUUM INTO，无需停止 Verdaccio）
pnpm db:backup /backup/verdaccio-$(date +%F).db --as alice

# 方式二：sqlite3 客户端的在线备份
sqlite3 /path/to/verdaccio.db ".backup '/backup/verdaccio-$(date +%F).db'"
```

`db:backup` 通过 `VACUUM INTO` 生成一致性快照副本，**不会阻塞**当前库的读写；
目标文件必须不存在（已存在时报错，需覆盖时加 `--force`）。`--force` 采用
「先写同目录临时文件、成功后再替换旧目标」的方式：备份失败时旧文件仍保留，
不会出现先把旧备份删掉再失败的窗口。
也可在停止 Verdaccio 后直接复制文件。

### 7.1 恢复（db:restore）

`pnpm db:restore <source> --db file:./data/verdaccio.db` 把一份备份恢复到
`--db` 指向的库，流程为：只读打开源文件执行 `PRAGMA integrity_check`
（不通过即中止，不产生任何改动）→ 检查目标与源不是同一文件、目标没有
`-wal`/`-shm` 伴随文件 → 同目录临时文件 `copyFile` → （`--force` 时删除旧目标）
→ 原子 `rename` 落位。语义要点：

- **恢复会整体替换目标库**，执行前请确认 Verdaccio 已停止（残留 `-wal`/`-shm`
  会被拒绝，报错信息列出的文件即为证据）；
- 目标不存在时无需管理员凭据（此时没有可验证的账号库）；覆盖既有库必须提供
  有效的管理员凭据（`--as` + `--admin-password`）且加 `--force`；
- 恢复完成后建议重启服务并做一次冒烟（登录、读包），必要时自行再跑一次
  `integrity_check`。

### 7.2 备份—恢复演练

建议按下面的闭环每季度演练一次，确认「备份确实可用」而不仅是「能生成文件」。
以下命令假设 `--db file:./data/verdaccio.db`、管理员 `alice`：

```bash
# 0) 停服务（留一个干净的文件状态，避免恢复时被 -wal/-shm 拒绝）
sudo systemctl stop verdaccio

# 1) 备份（在线热备也可以不停服务；这里为演练走停服路径）
pnpm db:backup /backup/verdaccio-$(date +%F).db --as alice

# 2) 模拟数据丢失：把当前库移开（不要直接删）
mv data/verdaccio.db /tmp/verdaccio-lost.db

# 3) 恢复：目标缺失，无需管理员凭据
pnpm db:restore /backup/verdaccio-$(date +%F).db --db file:./data/verdaccio.db

# 4) 复核：恢复出的库可读、账号齐全
sqlite3 data/verdaccio.db 'PRAGMA integrity_check;'
pnpm user:list --db file:./data/verdaccio.db --as alice

# 5) 重启冒烟：登录 + 发布/拉取一个包，确认认证链正常
sudo systemctl start verdaccio
```

若想演练「覆盖既有库」路径，第 2 步改为保留原库不动，第 3 步加
`--force`，并额外验证错误凭据会被拒绝、不带 `--force` 会报「已存在」。

旧版本库首次打开会自动补列（如 `users.password_changed_at`，并把 1970 占位值
回填为 `created_at`、列默认值重建为 `CURRENT_TIMESTAMP`）、清理历史遗留表、
补齐外键与索引（含 `group_users(group_id)`）。

## 8. 常见问题

| 现象 | 原因与处理 |
| --- | --- |
| 启动时报 Node 版本不支持 | 升级 Node 至 `^20.19 \|\| ^22.12 \|\| >=24` |
| `better-sqlite3` 安装/加载失败 | 安装编译工具链后重新安装；pnpm 用户确认构建脚本已在 `pnpm-workspace.yaml` 放行 |
| 启动时 `SQLITE_CANTOPEN` | 数据目录不存在或 Verdaccio 进程无写权限，检查 `url` 指向路径 |
| 认证时提示用户不存在 | 检查插件 `url` 与实际使用的库文件是否一致（相对路径以进程 cwd 为基准） |
| 口令哈希校验失败 | `password_secret` 必须与注册时一致；变更会导致存量账号失效 |
| 管理命令提示缺少 `lib/` | 先执行 `pnpm install`（或 `pnpm build`）生成编译产物 |
| 从其他认证后端迁入 | 见 [migration.md](migration.md)：`verdaccio-sqlite` 的 PBKDF2 哈希可直通，htpasswd 系需重置口令 |
