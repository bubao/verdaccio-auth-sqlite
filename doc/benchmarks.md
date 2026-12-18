# 性能与供应链基准（本机实测）

本页数值全部来自本机（Apple Silicon macOS）真实运行，命令与脚本思路随附，便于复现。
计时类读数为浮动值，重复运行会有几个百分点波动；结论只引用量级与占比。

## 1. 环境

- CPU：Apple M3 Pro（11 核），系统 darwin arm64
- Node：v24.24.0
- better-sqlite3：12.11.1（原生模块，项目锁定版本）
- 库状态：WAL + `synchronous=NORMAL` + `busy_timeout=5000`（与生产一致）
- 样本量：每项 30000 次顺序调用（可用环境变量 `BENCH_N` 调整）

## 2. 认证 QPS 与审计写入开销

原始输出（一次完整运行）：

```text
=== ENV ===
node        : v24.24.0
platform    : darwin arm64
cpu         : Apple M3 Pro x11
better-sqlite3: 12.11.1
BENCH_N     : 30000
=== AUTH QPS ===
authenticate(success): 30000 ops / 65164.7 ms -> 460 ops/s, 2172.16 us/op
authenticate(success): 30000 ops / 62321.4 ms -> 481 ops/s, 2077.38 us/op
=== QUERY DECOMPOSITION ===
findByUsername(alice): 30000 ops / 268.5 ms -> 111749 ops/s, 8.95 us/op
findByCredentials(alice, secret): 30000 ops / 61251.0 ms -> 490 ops/s, 2041.70 us/op
=== RAW AUDIT INSERT ===
recordAuditEvent('bench.mark'): 30000 ops / 621.5 ms -> 48269 ops/s, 20.72 us/op
=== AUTHORIZE (isPackageGranted) ===
isPackageGranted(@org/pkg): 30000 ops / 343.8 ms -> 87247 ops/s, 11.46 us/op
```

前两条 `authenticate` 分别是审计开启 / 关闭各跑一遍（顺序执行、同一账号成功路径）。
读数解读：

| 指标                           | 读数                           | 说明                             |
| ------------------------------ | ------------------------------ | -------------------------------- |
| 认证（含审计）                 | 约 460–481 ops/s（≈2.1 ms/次） | 两次运行、开关审计的差异在噪声内 |
| 仅口令校验 `findByCredentials` | 约 490 ops/s（≈2.04 ms/次）    | 与完整认证几乎等速               |
| 仅按名查库 `findByUsername`    | 约 112k ops/s（≈9 µs/次）      | 纯 SQL 查询                      |
| 单条审计写入                   | 约 48k ops/s（≈21 µs/次）      | 单次 `INSERT`                    |
| 授权判定 `isPackageGranted`    | 约 87k ops/s（≈11 µs/次）      | 含通配匹配                       |

结论：**认证延迟由 PBKDF2（默认 10000 次迭代，sha512）决定**，约占 99%；
审计写入仅约 21 µs/次（占比 ~1%），开关审计的端到端差异被 KDF 抖动淹没。
调低 `password_iterations` 可近乎线性地提升认证吞吐，代价是抗离线爆破能力下降，
应按安全要求权衡，而不是先优化 SQL。

复现思路（脚本为临时文件，用后即删；核心调用如下）：

```js
const store = new SqliteStore(`file:${dbPath}`);
store.createUser({ username: 'alice', password: hashPassword('secret', 'pepper'), role: 'admin' });
const service = createAuthService({
	store,
	logger,
	t: (k) => k,
	passwordSecret: 'pepper',
	passwordIterations: 10000,
	allowRegistration: true,
	maxLoginFailures: 5,
	lockoutMinutes: 15,
	passwordMaxAgeDays: 0,
	passwordPolicy: {},
	defaultPolicy: 'allow',
	audit: (event, fields) => store.recordAuditEvent(event, fields),
});
// 计时循环内调用 service.authenticate('alice', 'secret', cb)；
// 以及 store.findByUsername / findByCredentials / recordAuditEvent / isPackageGranted
```

## 3. 关键查询计划（EXPLAIN QUERY PLAN）

```text
-- users by username
   SEARCH users USING INDEX users_username_key (username=?)
-- login_attempts by username
   SEARCH login_attempts USING INDEX sqlite_autoindex_login_attempts_1 (username=?)
-- groupsOf join
   SEARCH gu USING COVERING INDEX group_users_user_id_group_id_key (user_id=?)
   SEARCH g USING INTEGER PRIMARY KEY (rowid=?)
   USE TEMP B-TREE FOR DISTINCT
-- packages entries
   SCAN packages
-- packages_access by ids
   SEARCH packages_access USING INDEX packages_access_package_id_group_id_key (package_id=?)
-- group_users membership
   SEARCH group_users USING COVERING INDEX group_users_user_id_group_id_key (user_id=? AND group_id=?)
-- audit insert
-- audit recent list
   SCAN audit_events
```

解读：账号、失败计数、分组关系、包授权全部走索引，无全表扫描。两个 `SCAN` 需要说明：

- `packages`：授权判定时先取全部登记项做「精确名 / `@scope/*` 通配」过滤（见
  `src/db/queries/packages.ts` 的 `matchesPackagePattern`），代价随登记项数量线性
  增长。当前规模（通常几十到几百行）下约 11 µs/次，可接受；若未来登记达到数万行，
  再考虑把通配匹配下推成 SQL（前缀索引或 scope 列）。
- `audit_events`：`ORDER BY id DESC LIMIT 50` 利用 rowid 有序性反向扫描，读满 50 行
  即停，不是真正的全表遍历；`audit:export` 的全量导出才会整表扫描。

`audit insert` 没有计划行：写语句不使用查询计划。

## 4. 供应链审计（pnpm audit）

CI（`.github/workflows/ci.yml`）在 `pnpm install` 后执行：

```bash
pnpm audit --prod --registry=https://registry.npmjs.org
```

两点口径：仓库 `.npmrc` 指向 npmmirror，其不提供 audit 端点，因此显式走官方源；
只审计 `--prod`（进入发布产物的运行时依赖），开发链通告不阻断发版。

本机实测结果（`pnpm audit --prod`）：

```text
No known vulnerabilities found
```

全量审计（含 dev）另有一次读数：6 项通告（1 high / 5 moderate），全部位于
`jest → @jest/* → glob / minimatch` 工具链，不影响发布产物：

| 级别 | 包 | 受影响版本 | 修复版本 | 通告 |
| --- | --- | --- | --- | --- |
| high | glob | >=10.2.0 <10.5.0 | >=14.0.0 | [GHSA-5j98-mcp5-4vw2](https://github.com/advisories/GHSA-5j98-mcp5-4vw2) |
| moderate | minimatch | >=7.0.0 <11.0.1 | >=11.0.1 | [GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249) |
| moderate | glob | >=9.0.0 <13.0.7 | >=14.0.0 | [GHSA-3g3m-2fjr-6pw4](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4) |
| moderate | glob | >=13.0.5 <=14.0.5 | >=14.0.6 | [GHSA-qxr8-q827-836c](https://github.com/advisories/GHSA-qxr8-q827-836c) |
| moderate | minimatch | >=7.4.0 <=11.0.7 | >=11.0.8 | [GHSA-c859-jr93-m5j4](https://github.com/advisories/GHSA-c859-jr93-m5j4) |
| moderate | glob | <=14.0.5 | >=14.0.6 | [GHSA-c6wh-w8c3-cv3g](https://github.com/advisories/GHSA-c6wh-w8c3-cv3g) |

这些包只在测试期执行，运行时与 npm 包内容均不包含；彻底修复需要 jest 主版本
升级后重新验证覆盖率门禁，属独立任务，不在本次范围内。
