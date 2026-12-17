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

| 命令 | 作用 |
| --- | --- |
| `pnpm build` | `tsc` 编译到 `lib/` |
| `pnpm test` | Jest：插件单测（mock `SqliteStore`）+ 真实 SQLite 集成测试 |
| `pnpm lint` | ESLint（flat config，`eslint.config.mjs`） |
| `pnpm user:add/list/get/passwd/set-role/remove` | 用户管理与角色维护，实现见 `scripts/users.mjs` |

## 3. 代码约定

- **缩进**：Tab；**引号**：单引号（见 `.editorconfig`）。
- **注释**：公开/私有方法使用带描述的 JSDoc（`@param` / `@returns` /
  `@throws` 必须写含义，不写只有参数名的空壳注释）；中文描述。
- **模块职责**：入口只做 re-export；插件逻辑在 `plugin.ts`；SQL 访问集中在
  `db.ts`（`SqliteStore`）；表结构只在 `schema.ts` 定义；角色常量在
  `roles.ts`；密码策略在 `password.ts`。新增逻辑请放入语义匹配的模块，
  避免重新堆回单文件。
- **类型集中**：Verdaccio 配置相关类型放 `types/index.ts`。
- **风格检查**：提交前运行 `pnpm lint` 与 `pnpm build`。

## 4. 测试

- `src/__tests__/index.test.ts`：插件用例，通过 mock `SqliteStore` 覆盖认证、
  授权、用户管理分支，不依赖真实数据库。
- `src/__tests__/db.test.ts`：`SqliteStore` 集成测试，在系统临时目录打开真实
  SQLite 文件，覆盖自动建表、凭据查询、分组授权与级联删除等 SQL 逻辑。
- 新增行为请同步补充用例；保持回调语义（成功/失败回传格式）断言准确。

## 5. 数据库变更流程

结构以幂等 DDL（`CREATE ... IF NOT EXISTS`）形式内嵌在 `src/schema.ts`，
并在 `scripts/init.sql` 保留同一段手工初始化脚本：

1. 修改 `src/schema.ts` 的 `SCHEMA_SQL`，**同步更新** `scripts/init.sql`；
2. 历史版本的数据库文件结构与现版本一致，通常可直接沿用；确需增量变更
   （如加列）时，请在 PR 描述中给出旧库的升级语句；
3. 若改动影响查询，同步调整 `src/db.ts` 并补充 `db.test.ts` 用例。

> 提示：`.gitignore` 会忽略 `lib/`、`*.db` 与 `.env`；请勿提交数据库文件。

## 6. 发布流程

1. 更新 `package.json` 的 `version` 并更新 `CHANGELOG.md`；
2. `pnpm build`（`prepack` 也会自动构建，确保 `lib/` 最新）；
3. 按需执行 `npm publish`（包内仅含 `lib/`，见 `files` 字段）。

发布后 npm 页面默认展示 `README.md`；中英文档随包分发。
