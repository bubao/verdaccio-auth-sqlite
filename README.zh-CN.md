# verdaccio-auth-sqlite

[English](README.md) | 简体中文

基于 SQLite（通过 `better-sqlite3` 直连）的 Verdaccio 认证插件。用户、分组与包级授权关系都保存在单个 SQLite 文件中，小型私有仓库无需外部数据库，也无需任何迁移工具。

## 环境要求

- Node.js ^20.19 || ^22.12 || >=24（工具链基线，不再支持 Node 18）
- pnpm（本仓库使用 pnpm workspaces 配置）

## 安装

```bash
pnpm add verdaccio-auth-sqlite
```

## 配置

在 Verdaccio 实例的 `config.yaml` 中：

```yaml
auth:
  auth-sqlite:
    url: file:/opt/verdaccio/data/verdaccio.db
    password_secret: change-me-to-a-long-random-string
```

- `url`（必填）：数据库地址的**唯一来源**。`file:` 前缀可省略，内部会自动剥离；
  相对路径以 Verdaccio 进程的当前工作目录为基准，生产部署建议使用绝对路径。
- `password_secret`：PBKDF2 口令哈希所用的盐。留空则明文存储口令，仅建议在本地
  实验环境使用。
- `allow_registration`：设为 `false` 可**锁定注册**——远程 `npm adduser` 会被
  拒绝，账号只能由管理员通过 `pnpm user:add` 创建。默认 `true`。

插件启动即打开数据库并执行幂等 DDL（`CREATE ... IF NOT EXISTS`），空文件自动
就绪——没有 `DATABASE_URL`、`.env`、代码生成或迁移步骤。同一段 DDL 也提供在
[scripts/init.sql](scripts/init.sql)，如需手工预建表可直接执行：
`sqlite3 data/verdaccio.db < scripts/init.sql`。

注意：SQLite 访问依赖原生模块 `better-sqlite3`。其安装脚本已在 `pnpm-workspace.yaml`
中放行；如果你启用了依赖打包（vendor）或禁用了构建脚本，请在安装后手动编译它。

## 数据库初始化

完整部署教程（config.yaml、冒烟测试、备份、故障排查）见
[doc/deployment.md](doc/deployment.md)。

## 数据模型

| 表 | 用途 |
| --- | --- |
| `users` | 账号；`username`、`password`、`role`（`admin`/`user`） |
| `groups` | 用户拥有的分组 |
| `group_users` | 用户-分组归属（`role` 默认为 `owner`） |
| `group_scopes` / `group_scopes_users` | 分组维度的 scope 权限 |
| `packages` | 包登记（`name` + `scope` 唯一） |
| `packages_access` | 授权记录：每个「包/用户」或「包/分组」各一条 |

## 项目结构

```
src/
├── index.ts      # 入口：re-export 插件类与 PLUGIN_KEY
├── plugin.ts     # AuthSqlitePlugin：authenticate / allow_* / adduser / changePassword
├── db.ts         # SqliteStore：better-sqlite3 连接与全部 SQL 访问
├── schema.ts     # SCHEMA_SQL：打开数据库时执行的幂等 DDL
├── roles.ts      # admin/user 角色常量（与 CLI 共用）
└── password.ts   # hashPassword()：PBKDF2 策略
scripts/
├── users.mjs     # 本地管理员 CLI：pnpm user:add / list / get / passwd / set-role / remove
└── init.sql      # 手工建表脚本（与 src/schema.ts 同一段 DDL）
```

## 授权规则

- `authenticate` 校验 PBKDF2 哈希，并与其他 Verdaccio 认证插件一样返回用户名下
  的分组名列表。
- `allow_access` / `allow_publish` / `allow_unpublish` 共用同一规则：包没有
  `packages_access` 记录时，对所有已认证用户开放；一旦该包存在授权记录，则必须
  命中用户直授或用户所属分组的授权。匿名调用一律拒绝。
- `adduser` 拒绝重复的用户名，且注册的账号一律为普通用户 `user`（最小权限）。
- `changePassword` 先校验旧口令，再写入新口令。

## 账号管理

本地管理命令（随源码仓库分发，不在 npm 包内），以库内 `admin` 角色鉴权：

```bash
export AUTH_SQLITE_PASSWORD_SECRET=<与 config.yaml 相同的盐>
pnpm user:add alice            # 空库首个用户自动成为 admin
pnpm user:list --as alice      # 校验 alice 的口令后列出全部用户
```

完整命令矩阵见 [doc/deployment.md](doc/deployment.md) 第 7 节。

## 开发

```bash
pnpm install        # 安装依赖并构建 lib/
pnpm build          # tsc -> lib/
pnpm test           # jest：插件单测 + 真实 SQLite 集成测试
pnpm lint           # eslint
```

## 许可证

MIT
