/** English help text for the local admin CLI (message key: cli.help) */
export const EN_HELP = `Usage: user:<command> [options]

Commands:
  add <username>            Create a user (interactive password, or --password)
  list                      List all users
  get <username>            Show user details and groups
  passwd <username>         Reset a password (admin action, no old password)
  set-role <user> <role>    Grant/revoke admin (admin | user)
  disable <username>        Disable a user (blocks sign-in and admin operations;
                            the last enabled administrator is protected)
  enable <username>         Re-enable a disabled user
  remove <username>         Delete user (interactive confirm, or --force; --purge-tokens <dir>
                            also drops this user's tokens from the Verdaccio token store)

Groups:
  group:add <name>          Create a group (--owner defaults to the --as admin)
  group:rename <old> <new>  Rename a group
  group:remove <name>       Delete a group with its members/scopes (interactive confirm, or --force)
  group:list                List all groups
  group:members <name>      List group members
  group:add-member <g> <u>  Add a member
  group:remove-member <g> <u>  Remove a member

Package grants:
  grant <pkg> user:<u>|group:<g>   Grant user/group access to a package (registers it; @scope/* wildcard allowed)
  revoke <pkg> user:<u>|group:<g>  Revoke a grant
  pkg:list [package]               Show package grants (optionally one package)

Audit:
  audit:list [limit]          Show recent audit events (default 50, newest first)
  audit:export [--out f]      Export all audit events (--format json|csv, default json)
  audit:prune --before DATE  Delete events older than DATE (YYYY-MM-DD, that day kept)

Backup & security:
  db:backup <target>         Online hot backup to a target file (VACUUM INTO; --force replaces an
                             existing target first)
  db:restore <source>        Restore a backup into --db (integrity_check first; --force overwrites)
  security:status            Overview of accounts with failures or active locks
  tokens:list <u>            Show local npm tokens of a user (--storage <dir> required)

Invite codes (controlled sign-up when allow_registration=false):
  invite:create              Create a one-time invite code (--note, --expires-in <days>)
  invite:list                List all invite codes
  invite:revoke <code>       Revoke an invite code

Backup & migration:
  export [--out file]        Export all accounts as JSON (contains password hashes; treat as a
                             password vault)
  import <file|->            Import accounts from JSON (--on-duplicate error|skip|overwrite)

Languages:
  locale:dump                Dump the effective message table of a locale as JSON
                             (--locale <tag>, --locale-dir <dir>, --out <file>)
  locale:check <dir>         Validate a custom locale directory: unknown and missing keys
                             (--strict also fails on missing keys)

Common options:
  --db <url>                SQLite location (default file:./data/verdaccio.db)
  --as <admin>              Execute as this admin (credentials verified; required)
  --admin-password <pw>     Non-interactive admin password (stays in shell history; use wisely)
  --secret <salt>           PBKDF2 salt (defaults to AUTH_SQLITE_PASSWORD_SECRET)
  --password <pw>           Non-interactive new password (stays in shell history; use wisely)
  --locale <tag>            UI language (defaults to AUTH_SQLITE_LOCALE; any registered tag works)
  --locale-dir <dir>        Custom locale directory (default ./locales, loaded if present):
                             loads <tag>.yaml|.yml|.json|.js|.cjs on top of the built-ins
  --role <admin|user>       Role for add; default: first user admin, others user
  --owner <username>        Owner for group:add (defaults to the --as admin)
  --force                   Skip confirmation on delete
  --purge-tokens <dir>      remove: drop this user's tokens from <dir>/.token-db.json
                             (tokens are not stored in the auth SQLite database)
  --storage <dir>           Verdaccio storage dir for tokens:list
  --format json|csv         Output format for audit:export (default json)
  --before YYYY-MM-DD       Cut-off date for audit:prune
  --note <text>             Note for invite:create
  --expires-in <days>       Validity window for invite:create (default: never expires)
  -h, --help                Show this help

Examples:
  pnpm user:add alice                       # first user in an empty DB becomes admin
  pnpm user:list --as alice                 # verifies alice's admin password, then lists
  pnpm user:set-role bob admin --as alice
  pnpm user:remove bob --force --as alice
  pnpm group:add team-a --as alice          # owned by alice
  pnpm group:members team-a --as alice
  pnpm grant my-pkg group:team-a --as alice
  pnpm revoke my-pkg user:bob --as alice
  pnpm pkg:list --as alice
  pnpm db:backup ./backup.db --as alice
`;
