# 部署教程

本文介绍如何在 Verdaccio 私有仓库中部署 `verdaccio-auth-sqlite`，涵盖环境准备、
配置、数据库就绪方式、账号授权、验证与备份。

## 1. 环境要求

- Node.js `^20.19 || ^22.12 || >=24`（工具链基线，不支持 Node 18）
- pnpm（源码部署需要，可执行用户管理 CLI）；通过 npm 包使用时只需要 npm
- C/C++ 工具链（仅在需要从源码编译 `better-sqlite3` 时）：Linux 安装
  `python3 make g++`，macOS 安装 Xcode Command Line Tools。多数平台会直接
  下载预编译二进制，可忽略
- Verdaccio 5.x（插件按 `@verdaccio/types` 10.x 构建）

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
plugins: ./plugins        # Verdaccio 5 的默认插件目录（本地安装时可忽略该行）

auth:
  auth-sqlite:
    url: file:/opt/verdaccio/data/verdaccio.db
    password_secret: please-change-me-to-a-long-random-string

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
- `password_secret`：PBKDF2 盐值，请使用长随机串并妥善保管；更换它会导致
  所有存量口令失效。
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

## 5. 手动初始化数据库（可选）

通常不需要——打开数据库即自动建表。仅在需要提前建表（审计、只读副本初始化、
禁用插件自动建表的环境）时，在目标 SQLite 文件上执行 `scripts/init.sql`
（仓库文件，内容与 `src/schema.ts` 一致）：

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
  | `pnpm user:remove <username> [--force] [--purge-tokens <dir>]` | 删除用户及其授权记录（默认交互确认）；`--purge-tokens` 同步清除 `<dir>/.token-db.json` 中该用户的 token |

  ```bash
  export AUTH_SQLITE_PASSWORD_SECRET=$(openssl rand -hex 32)   # 盐值走环境变量
  pnpm user:add alice --db file:./data/verdaccio.db          # 空库首个用户自动成为 admin
  pnpm user:list  --db file:./data/verdaccio.db --as alice   # 交互校验 alice 的管理员口令
  ```

  说明：口令交互输入时不回显且需两次确认，避免留在 shell 历史；删除用户前
  会清理其 `packages_access` / `group_users` / `group_scopes_users` 关联，
  若该用户仍是某些分组的拥有者则拒绝删除（需先移交或删除分组）。
  npm token 由 Verdaccio 存储在 `<storage>/.token-db.json`（不在本插件库中），
  删除账号后旧 token 仍可通过验签；如需一并失效，追加
  `--purge-tokens <storage-dir>` 直接清除该用户的 token 记录（见
  `doc/security.md` §8）。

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
  | `pnpm grant <pkg> user:<u>\|group:<g>` | 授予用户/分组对某包的访问权（同时登记该包） |
  | `pnpm revoke <pkg> user:<u>\|group:<g>` | 撤销授权 |
  | `pnpm pkg:list [package]` | 查看包授权明细 |

  ```bash
  pnpm group:add team-a --db file:./data/verdaccio.db --as alice
  pnpm group:add-member team-a bob --db file:./data/verdaccio.db --as alice
  pnpm grant internal-pkg group:team-a --db file:./data/verdaccio.db --as alice
  pnpm pkg:list --db file:./data/verdaccio.db --as alice
  ```

  授权规则：「未登记到 `packages` 表的包对所有已认证用户开放；一旦登记且有
  `packages_access` 记录，则需要用户直授或所属分组命中」。删除分组会同时删除
  以该组名义的授权行（不会转成组拥有者的直授）。

- **审计日志**：`audit_events` 表记录认证成败、注册、改密、授权拒绝等事件，
  可用 `pnpm audit:list [limit] --as <admin>` 查询（见 config 的
  `audit_enabled`，默认开启）。

## 7. 备份

数据库是单个 SQLite 文件，可直接备份；推荐使用 SQLite 在线备份以保证一致性：

```bash
sqlite3 /path/to/verdaccio.db ".backup '/backup/verdaccio-$(date +%F).db'"
```

或在停止 Verdaccio 后直接复制文件。恢复时把文件放回插件 `url` 指向的位置即可。

## 8. 常见问题

| 现象 | 原因与处理 |
| --- | --- |
| 启动时报 Node 版本不支持 | 升级 Node 至 `^20.19 \|\| ^22.12 \|\| >=24` |
| `better-sqlite3` 安装/加载失败 | 安装编译工具链后重新安装；pnpm 用户确认构建脚本已在 `pnpm-workspace.yaml` 放行 |
| 启动时 `SQLITE_CANTOPEN` | 数据目录不存在或 Verdaccio 进程无写权限，检查 `url` 指向路径 |
| 认证时提示用户不存在 | 检查插件 `url` 与实际使用的库文件是否一致（相对路径以进程 cwd 为基准） |
| 口令哈希校验失败 | `password_secret` 必须与注册时一致；变更会导致存量账号失效 |
| 管理命令提示缺少 `lib/` | 先执行 `pnpm install`（或 `pnpm build`）生成编译产物 |
