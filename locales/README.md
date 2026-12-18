# 本地自定义语言目录

本目录是 `verdaccio-auth-sqlite` 的**约定语言目录**：插件启动时若发现 `<Verdaccio 进程 cwd>/locales/`
存在，就会读取其中的语言文件并叠加到内置 `zh-CN` / `en-US` 之上；也可用配置
`auth.auth-sqlite.locale_dir` 指向其他目录（CLI 为 `--locale-dir`）。

> 本目录下除本 README 之外的语言文件（`*.yaml` / `*.yml` / `*.json` / `*.js` / `*.cjs`）
> 均已被 `.gitignore` 忽略——自定义文案属于部署环境，不进入版本库。

## 文件命名与格式

文件名（不含扩展名）即语言标签，如 `zh-CN.yaml`、`fr-FR.yml`、`ja.json`。
推荐 YAML（可写注释、按领域嵌套）；四种写法等价：

```yaml
# locales/zh-CN.yaml —— 只写想改的键即可，未提及的键回落内置中文
error:
    generic: 出错了，请稍后重试（自定义）
ui:
    nav:
        users: 用户列表
```

- 嵌套对象会扁平化为点分键：`ui.nav.users` 等价于扁平写法 `"ui.nav.users": "用户列表"`。
- 同名标签的多个文件按键合并；不同文件按文件名排序依次叠加，后加载者生效。
- 新文件名即新语言，例如新建 `fr-FR.yaml` 后用 `locale: fr-FR` 选用。
- 内联配置 `auth.auth-sqlite.messages` 优先级最高（高于本目录），适合改一两句话。
- `.js` / `.cjs` 会以 CommonJS `require` 执行：只在本机可信目录使用。

## 校验与导出

```bash
pnpm locale:dump --locale zh-CN            # 导出当前生效的全部文案为 JSON
pnpm locale:dump --out zh-CN.json          # 导出到文件，直接当作编辑模板
pnpm locale:check locales                  # 报告未知键（拼错）与缺键数
pnpm locale:check locales --strict         # 缺键也算失败（翻译完整性检查）
```

插件侧可在 `auth.auth-sqlite.locale_check` 配 `warn`（启动日志报告未知键）或
`error`（未知键直接构造失败），缺省 `off` 不校验。

> 键的完整清单以 `locale:dump` 的输出为准（内置键 + 已加载自定义键）。
