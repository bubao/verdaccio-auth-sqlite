# 迁移指南：从 verdaccio-sqlite / htpasswd 迁入

面向已经使用其他认证后端、准备换成本插件的读者。覆盖三类来源：第三方
`verdaccio-sqlite`（bchanudet，最新 1.0.2）、`htpasswd`（含 Verdaccio 官方的
`@verdaccio/auth`——它默认就依赖 `verdaccio-htpasswd`，账号文件同为 `.htpasswd`），
以及本插件自身的旧库搬迁（升级 / 跨机迁移）。

迁移的本质只有三件事：**账号数据 → `user:import`**、**分组与包授权 → CLI 重建**、
**历史审计不迁移**（`audit_events` 只记录新库事件）。因此先花一分钟确认口令哈希
形态，它决定了用户是否需要改密。

## 1. 口令哈希兼容边界

`verifyPassword`（`src/password.ts`）只接受三种存储形态：

| 来源 | `users.password` 形态 | 迁移动作 |
| --- | --- | --- |
| 本插件当前版本 | `v1$<迭代>$<盐hex>$<摘要hex>` | 直接导入，无需处理 |
| 本插件旧版本 / `verdaccio-sqlite` | 128 位 hex，即 PBKDF2-SHA512(口令, secret, 10000, 64B) | 沿用同一 `password_secret` 即可原样导入 |
| 明文 | 原文 | 可以导入（常量时间比对），但生产环境应尽快改密 |
| htpasswd / `@verdaccio/auth` | `$2y$…`（bcrypt）、`$apr1$…`、`{SHA}…`、crypt | **无法校验**，必须重置 |

关键点：`verdaccio-sqlite` 官方仓库 `src/index.ts` 的 `hash()` 用的正是
`pbkdf2Sync(password, password_secret, 10000, 64, 'sha512')`，与本插件的旧版格式
逐参数一致；只要新配置写同一个 `password_secret`，它的用户表口令可以不经转换
直接导入。htpasswd 系（含官方 auth）常用 bcrypt 等算法，本插件不为此引入 bcrypt
依赖，也不做只读兼容层——这是有意的取舍。

导入后抽查方式：`npm login --registry <url>` 用原口令登录一次，或
`pnpm user:get <username> --db file:<path> --as <admin>` 确认账号与分组存在。
旧格式哈希不会在登录时被重算，只在下次改密（`changePassword` / `user:passwd`）后
升级为 `v1$…`。

## 2. 通用流程（五步）

1. **备份旧数据**：旧 SQLite 文件、`.htpasswd`、`<storage>/.token-db.json` 各留一份。
2. **装好新插件并初始化**：按 [doc/deployment.md](deployment.md) §3 配置，指向一个
   新库（或空文件），创建首个管理员。若走第 1 节的「旧格式直通」路线，此处的
   `password_secret` 必须与旧后端一致。
3. **整理成 `user:import` JSON**：数组，每项 `{ "username": "...", "password": "...", "role": "user" }`
   （`role` 可省，缺省 `user`；`role` 只认 `admin` / `user`）。
4. **重建分组与包授权**：`group:add` / `group:add-member` / `grant`，见 §3、§4。
5. **冒烟与观察**：抽查登录、读包、发布；`audit:list` 看 `auth.success`；确认无误后
   归档旧数据（见 §5 回滚口径）。

导入命令本身（源文件或直接管道）：

```bash
pnpm user:import /tmp/users.json --on-duplicate skip --db file:./data/verdaccio.db --as alice
cat users.json | pnpm user:import - --on-duplicate overwrite --db file:./data/verdaccio.db --as alice
```

`--on-duplicate` 三选一：`error`（默认，遇同名即失败退出）、`skip`（保留库内既有
账号不动）、`overwrite`（用导入的口令哈希与角色覆盖）。首次迁移建议先在一份副本上
用 `error` 跑一遍，确认没有意外同名。

## 3. 从 verdaccio-sqlite 迁入

前提：其库为 `users(guid, username, password)` / `groups(guid, name)` / `user_group(guid_user, guid_group)` 三张表（见其官方 `example/create-database.sql`）。
它只做认证 + 分组，没有包级授权概念。

### 3.1 导出账号

```bash
sqlite3 -json /path/to/old.db \
  "SELECT username, password, 'user' AS role FROM users" > /tmp/users.json
```

若本机 `sqlite3` 版本较老不支持 `-json`，可在源码仓库用 `better-sqlite3` 兜底：

```bash
node -e '
const Database = require("better-sqlite3");
const db = new Database("/path/to/old.db", { readonly: true });
console.log(JSON.stringify(
  db.prepare("SELECT username, password, ? AS role FROM users").all("user"),
  null, 2));
'
```

`verdaccio-sqlite` 没有「管理员」概念，全部导出为 `user`；需要管理员的账号在导入
后单独提拔：

```bash
pnpm user:set-role bob admin --db file:./data/verdaccio.db --as alice
```

### 3.2 重建分组

先取出「分组 → 成员」对：

```bash
sqlite3 -json /path/to/old.db \
  "SELECT g.name AS group, u.username AS member
     FROM user_group ug
     JOIN users  u ON u.guid = ug.guid_user
     JOIN groups g ON g.guid = ug.guid_group" > /tmp/groups.json
```

分组数量通常不多，按结果手工重建即可（示例两条）：

```bash
pnpm group:add team-a --db file:./data/verdaccio.db --as alice
pnpm group:add-member team-a bob --db file:./data/verdaccio.db --as alice
```

语义差异提醒：`verdaccio-sqlite` 认证成功时把 `usergroups` 逗号串原样回传（可能含
空串）；本插件回传分组名数组，分组为空时兜底回传 `[username]`，与官方 htpasswd 的
约定一致。若你的 CI 依赖某个特定分组名，请确认它在 `groups` 里真实存在。

### 3.3 包授权

`verdaccio-sqlite` 时代所有已认证用户都能访问所有包；迁入后未登记的包同样按
`default_policy`（缺省 `allow`）开放。要收紧就按新模型登记，例如整个 scope 授权：

```bash
pnpm grant '@myorg/*' group:team-a --db file:./data/verdaccio.db --as alice
```

## 4. 从 htpasswd / 官方 auth 迁入

官方 `@verdaccio/auth` 的默认后端是 `verdaccio-htpasswd`，账号落在
`<storage>/.htpasswd`，每行一条 `username:hash`。bcrypt / apr1 / crypt / `{SHA}`
哈希都无法被本插件校验，因此 **账号名可迁、口令必须重置**。两种做法：

### 方案 A：批量临时口令（推荐）

```bash
awk -F: '{print $1}' /path/to/.htpasswd
```

拿到名单后生成导入文件（随机临时口令，导入后立即通知本人改密；源码仓库有
`crypto` 可用）：

```bash
node -e '
const { randomBytes } = require("node:crypto");
const { readFileSync, writeFileSync } = require("node:fs");
const names = readFileSync("/tmp/usernames.txt", "utf8").split("\n").map(s => s.trim()).filter(Boolean);
const rows = names.map(username => ({ username, password: randomBytes(9).toString("base64url"), role: "user" }));
writeFileSync("/tmp/users.json", JSON.stringify(rows, null, 2) + "\n");
console.log(`generated ${rows.length} rows`);
'
pnpm user:import /tmp/users.json --on-duplicate skip --db file:./data/verdaccio.db --as alice
```

若 `.htpasswd` 里有极少数明文行（冒号后直接是明文，无 `$`/`{SHA}` 前缀），其原文
可以直接作为 `password` 导入，但不要把它当成常规路径。

### 方案 B：邀请码自助入驻

保持 `allow_registration: false`，管理员批量发邀请码，用户用邀请码自注册
（邀请码即初始口令，一次性）：

```bash
pnpm invite:create --note "迁移入驻" --expires-in 7 --db file:./data/verdaccio.db --as alice
# 申请人执行：npm adduser --username carol --password <邀请码>
```

适合人数多、不方便逐一通知临时口令的场景。

### 分组与 token

htpasswd 没有分组概念（认证成功回传 `[username]`），如无需要可不建分组。
npm token 不在 `.htpasswd` 里，而在 `<storage>/.token-db.json`（按用户名存）：
同机迁移可以把 storage 目录一起带过去；跨机迁移则让用户重新 `npm login`。
本插件删除账号时可用 `--purge-tokens` 同步清理该文件里的 token。

## 5. 停机、灰度与回滚

- `user:import` 是直接写库的管理通道，不经过运行中的插件。建议在停机窗口或登录
  低谷执行，避免与线上认证并发写同一文件。
- 过渡期可以在 `auth:` 下**并列挂载两个插件**：Verdaccio 按列表顺序尝试，某一
  个认证失败会回落到下一个。把 `auth-sqlite` 放在旧插件前面即可灰度；出现异常
  时调整顺序或移除该行即完成回滚，无需动数据库。
- 数据库层面的回滚用现成工具：迁移前 `pnpm db:backup` 留档，出问题用
  `pnpm db:restore <备份> --force --db file:<path> --as <admin>` 整体还原
  （语义与限制见 [doc/deployment.md](deployment.md) §7.1）。
- 旧的后端配置、库文件、`.htpasswd` 在观察期内先别删，确认稳定后再归档。

## 6. 迁移后检查清单

- `pnpm user:list --as <admin>`：账号数量与旧后端一致，抽查几个 `user:get`；
- `pnpm group:list --as <admin>`：分组与成员关系正确；
- `pnpm pkg:list --as <admin>`：受控包与授权符合预期（通配登记用模式名显示）；
- `npm login` 抽查：重点验旧格式直通来的账号能否用原口令登录；
- `pnpm audit:list 20 --as <admin>`：`auth.success` / `auth.failure` 比例正常；
- `pnpm security:status --as <admin>`：没有异常锁定累积。

## 7. 明确不做

- **不迁移历史审计**：`audit_events` 从新库启用后开始记录，旧后端的日志不并入；
- **不兼容 bcrypt 等外部哈希**：不在本插件引入 bcrypt 依赖做只读校验，需要时就重置
  口令（有意取舍，见 §1）；
- **不迁移 npm token**：token 由 Verdaccio 自己存储与管理，本插件只提供
  `tokens:list` 查看与 `--purge-tokens` 清理。
