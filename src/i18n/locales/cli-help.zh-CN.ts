/** 本地管理 CLI 的中文帮助全文（作为 cli.help 消息） */
export const ZH_HELP = `用法: user:<command> [选项]

命令:
  add <username>            创建用户（口令交互输入，或用 --password）
  list                      列出全部用户
  get <username>            查看用户详情与所属分组
  passwd <username>         重置用户口令（无需旧口令）
  set-role <user> <role>   授予/撤销管理员（admin | user）
  disable <username>        禁用用户（禁止登录与管理操作；最后一名启用中的管理员受保护）
  enable <username>         恢复已禁用用户的登录
  remove <username>         删除用户（交互确认，或用 --force；--purge-tokens <dir>
                            同时清除 Verdaccio token 库中该用户的 token）

分组:
  group:add <name>          新建分组（--owner 指定拥有者，缺省为 --as 的管理员）
  group:rename <old> <new>  重命名分组
  group:remove <name>       删除分组及其成员/scope 关联（交互确认，或用 --force）
  group:list                列出全部分组
  group:members <name>      列出分组成员
  group:add-member <g> <u>   添加分组成员
  group:remove-member <g> <u> 移除分组成员

包授权:
  grant <pkg> user:<u>|group:<g>   授予用户/分组对某包的访问权（同时登记该包；<pkg> 可用 @scope/* 通配）
  revoke <pkg> user:<u>|group:<g>  撤销授权
  pkg:list [package]               查看包授权明细（可只看某个包）

审计:
  audit:list [limit]          查看最近的审计事件（默认 50 条，倒序）
  audit:export [--out f]      导出全量审计（--format json|csv，默认 json）
  audit:prune --before DATE  清理早于该日的事件（DATE 为 YYYY-MM-DD，当天保留）

备份与安全:
  db:backup <target>         在线热备到目标文件（VACUUM INTO；--force 允许先删旧目标）
  db:restore <source>        从备份恢复到 --db（先校验 integrity_check；--force 覆盖目标）
  security:status            有失败计数或仍在锁定期的账号总览
  tokens:list <u>            查看某用户名下的本地 npm token（--storage <dir> 必填）

邀请码（allow_registration=false 时的可控开户凭证）:
  invite:create              创建一次性邀请码（--note、--expires-in <days>）
  invite:list                列出全部邀请码
  invite:revoke <code>       撤销邀请码

备份与迁移:
  export [--out file]         导出全部账号为 JSON（含口令哈希，等同密码库，注意保管）
  import <file|->             从 JSON 导入账号（--on-duplicate error|skip|overwrite）

语言:
  locale:dump                 导出某语言当前生效的全部文案为 JSON
                             （--locale <tag>、--locale-dir <dir>、--out <file>）
  locale:check <dir>          校验自定义语言目录：报告未知键与缺键
                             （--strict 时缺键也算失败）

公共选项:
  --db <url>                SQLite 位置（默认 file:./data/verdaccio.db）
  --as <admin>              以该管理员身份执行（校验其口令与角色，必填）
  --admin-password <pw>     非交互模式指定管理员口令（会留在 shell 历史，慎用）
  --secret <salt>           PBKDF2 盐值（默认取环境变量 AUTH_SQLITE_PASSWORD_SECRET）
  --password <pw>           非交互模式指定新口令（会留在 shell 历史，慎用）
  --locale <tag>            界面语言（默认取 AUTH_SQLITE_LOCALE；可用已注册的自定义标签）
  --locale-dir <dir>        自定义语言目录（缺省 ./locales，存在才加载）：读取其中
                             <tag>.yaml|.yml|.json|.js|.cjs 并叠加到内置目录
  --role <admin|user>       add 时指定角色；缺省：首个用户 admin，其余 user
  --owner <username>        group:add 时指定拥有者（缺省为 --as 的管理员）
  --force                   删除时跳过确认
  --purge-tokens <dir>      remove 时清理该 storage 目录下 .token-db.json 中
                             对应用户的 token（auth 库的 SQLite 不存 token）
  --storage <dir>           tokens:list 时指定 Verdaccio storage 目录
  --format json|csv         audit:export 的输出格式（默认 json）
  --before YYYY-MM-DD       audit:prune 的截止日期
  --note <text>             invite:create 的备注
  --expires-in <days>       invite:create 的有效天数（缺省永久有效）
  -h, --help                显示帮助

示例:
  pnpm user:add alice                       # 空库首用户自动成为 admin
  pnpm user:list --as alice                 # 校验 alice 的管理员口令后列出
  pnpm user:set-role bob admin --as alice
  pnpm user:remove bob --force --as alice
  pnpm group:add team-a --as alice          # 由 alice 拥有的分组
  pnpm group:members team-a --as alice
  pnpm grant my-pkg group:team-a --as alice
  pnpm revoke my-pkg user:bob --as alice
  pnpm pkg:list --as alice
  pnpm db:backup ./backup.db --as alice
`;
