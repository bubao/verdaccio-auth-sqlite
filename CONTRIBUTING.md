# 贡献指南

感谢关注 `verdaccio-auth-sqlite`。本文说明开发环境、常用命令、代码约定与
发布流程。

## 1. 环境准备

- Node.js `^20.19 || ^22.12 || >=24`（工具链基线）
- pnpm（推荐最新版，仓库使用 pnpm workspaces 配置）

```bash
git clone <repo-url>
cd verdaccio-auth-sqlite
pnpm install        # 自动执行 prepare -> build；并触发依赖构建脚本
```

首次安装时 `better-sqlite3`、`esbuild`、`@parcel/watcher` 等原生/后置脚本已在
`pnpm-workspace.yaml` 的 `onlyBuiltDependencies` 中放行；若你使用更严格的
全局配置，请按提示执行 `pnpm approve-builds`。

## 2. 常用命令

| 命令                                            | 作用                                                       |
| ----------------------------------------------- | ---------------------------------------------------------- |
| `pnpm build`                                    | `clean.mjs` 清空 `lib/` 后 `tsc` 编译                      |
| `pnpm test`                                     | Jest：插件单测（mock `SqliteStore`）+ 真实 SQLite 集成测试 |
| `pnpm test:coverage`                            | 带覆盖率运行，`coverageThreshold` 四项卡口 100%            |
| `pnpm lint`                                     | ESLint（flat config，`eslint.config.mjs`）                 |
| `pnpm format` / `pnpm format:check`             | Prettier 写入 / 检查                                       |
| `pnpm user:add/list/get/passwd/set-role/remove` | 用户管理与角色维护，实现见 `scripts/users.mjs`             |

## 3. 代码约定

- **缩进**：Tab；**引号**：单引号（见 `.editorconfig`）。
- **注释**：公开/私有方法使用带描述的 JSDoc（`@param` / `@returns` / `@throws` 必须写含义，不写只有参数名的空壳注释）；中文描述。
- **模块职责**：入口只做 re-export；Verdaccio 回调在 `plugin.ts`，具体实现拆到
  `auth/`（authenticate / authorize / accounts），由 `createAuthService()` 注入
  数据层与策略；SQL 按领域拆在 `db/queries/`，连接生命周期在 `db/store.ts` 与
  `db/connection.ts`；表结构只在 `schema/` 定义；管理 REST API 在 `admin/`；
  角色常量在 `roles.ts`，密码策略在 `password.ts` + `password/issues.ts`，
  消息目录在 `i18n/`。新增逻辑请放入语义匹配的模块，避免重新堆回单文件。
- **类型集中**：Verdaccio 配置相关类型放 `types/index.ts`。
- **i18n 实例隔离**：运行时使用 `createMessageCatalog()` 的实例级目录，插件与 CLI
  各持一份；`MESSAGES` / `allMessages` 等模块级默认目录仅作向后兼容的委托，新代码
  请显式持有 catalog。自定义语言文件若是 `.js/.cjs`，会被 `require` 执行——只在
  文档与部署说明中标注该信任边界，加载源必须可信。
- **风格检查**：提交前运行 `pnpm lint`、`pnpm format:check` 与 `pnpm build`。

## 4. 测试

- `src/__tests__/index.test.ts`：插件用例，构造后替换 `plugin.store` 注入内存
  mock（见该文件的 `createPlugin`），覆盖认证、授权、账号管理、锁定、邀请码与
  i18n，不依赖真实数据库。
- `src/__tests__/admin.*.test.ts` + `helpers/admin.ts`：管理 REST API 用例，直接
  驱动 `admin/router.ts` 的框架无关核心（Basic Auth、用户/分组/授权/审计/元信息）。
- `src/__tests__/db.test.ts`：`SqliteStore` 集成测试，在系统临时目录打开真实
  SQLite 文件，覆盖自动建表、旧库迁移（删死表 / 补外键 / 合并重复行）、凭据
  查询、分组授权与级联删除等 SQL 逻辑。
- `src/__tests__/{cli,password,roles,i18n}.test.ts`：本地 CLI、口令哈希与历史
  兼容、角色判定、实例级消息目录与语言加载的独立用例。
- 新增行为请同步补充用例；保持回调语义（成功/失败回传格式）断言准确，并维持
  `coverageThreshold` 的全局 100% 卡口。

## 5. 数据库变更流程

结构以幂等 DDL（`CREATE ... IF NOT EXISTS`）形式内嵌在 `src/schema/`：每张表一个
`tables/*.ts`，索引集中在 `indexes.ts`，由 `index.ts` 拼装成 `SCHEMA_SQL`；依赖
「执行瞬间无重复数据」的部分唯一索引放在 `PARTIAL_INDEX_SQL`，由
`db/connection.ts` 在旧库合并去重后创建；并在 `scripts/init.sql` 保留同一段手工
初始化脚本：

1. 修改 `src/schema/tables/*.ts` / `src/schema/indexes.ts`，**同步更新** `scripts/init.sql`（内容 = `SCHEMA_SQL` + `PARTIAL_INDEX_SQL`，有漂移校验用例）；
2. 旧库增量加列写进 `db/connection.ts` 的 `migrate()`（幂等，重复执行忽略
   duplicate column）；历史版本的数据库文件结构通常可直接沿用，确需升级语句时
   请在 PR 描述中给出；
3. 若改动影响查询，同步调整 `src/db/queries/` 对应模块并补充 `db.test.ts` 用例。

> 提示：`.gitignore` 会忽略 `lib/`、`*.db` 与 `.env`；请勿提交数据库文件。
> `lib/` 是构建产物，`pnpm build` 会先经 `scripts/clean.mjs` 清空再编译，避免
> 目录重构后的旧文件遮蔽新模块解析。测试代码不参与构建产物（`tsconfig.build.json`
> 排除 `__tests__`，因此不会随包发布）；基础 `tsconfig.json` 仍包含测试文件，
> 编辑器与 `tsc --noEmit -p tsconfig.json` 会对测试做完整类型检查。

## 6. 发布流程

CI 不承担 npm 发布：`.github/workflows/release.yml` 只在打 `v*` 标签时校验标签版本
与 `package.json` 一致、复核发布包内容（`files` 仅含 `lib/`）；完整质量门禁
（生产依赖 audit + lint + format + 100% 覆盖率 + build）复用 `ci.yml`，两者都由
`v*` 标签触发。真正的 `npm publish` 由维护者在本地手动执行。

1. 更新 `package.json` 的 `version` 并更新 `CHANGELOG.md`；
2. `pnpm build`（先清空再编译，产物不含测试代码）；`prepack` 也会自动构建；
3. `pnpm prepublishOnly` 会串行执行 lint + 覆盖率 + build + `npm pack --dry-run`，
   并可用后者复核包内文件清单（`files` 仅含 `lib/`）；
4. 提交并推送形如 `v0.0.2` 的标签，CI 随即跑门禁与版本一致性校验；
5. 拉取该标签到本地，确认已登录官方源后执行
   `npm publish --registry=https://registry.npmjs.org`。仓库 `.npmrc` 指向
   npmmirror 仅供安装加速，发布必须显式走官方源；`--provenance` 只在 CI 环境
   可用，本地发布不要加。

发布后 npm 页面默认展示 `README.md`；中英文档随包分发。
