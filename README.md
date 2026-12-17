# verdaccio-auth-sqlite

English | [简体中文](README.zh-CN.md)

Verdaccio auth plugin backed by SQLite through `better-sqlite3`. Users, groups and
per-package grants live in a single SQLite file, so a small private registry needs
no external database and no migration tooling.

## Requirements

- Node.js ^20.19 || ^22.12 || >=24 (toolchain baseline; Node 18 is not supported)
- pnpm (this repository uses pnpm workspaces settings)

## Install

```bash
pnpm add verdaccio-auth-sqlite
```

## Configuration

In `config.yaml` of your Verdaccio instance:

```yaml
auth:
  auth-sqlite:
    url: file:/opt/verdaccio/data/verdaccio.db
    password_secret: change-me-to-a-long-random-string
```

- `url` (required): the **single source of truth** for the database location.
  The `file:` prefix is optional and stripped internally; relative paths resolve
  from the current working directory of the Verdaccio process, so production
  deployments should use an absolute path.
- `password_secret`: salt used for PBKDF2 password hashing. When empty, passwords
  are stored as-is, which is only acceptable for local experiments.
- `allow_registration`: set to `false` to lock registration — remote
  `npm adduser` requests are rejected and accounts can only be created by the
  administrator via `pnpm user:add`. Default: `true`.

The database opens on plugin startup and applies an idempotent DDL
(`CREATE ... IF NOT EXISTS`), so an empty file becomes ready automatically —
there is no `DATABASE_URL`, `.env`, generator or migrate step. The same DDL is
available as [scripts/init.sql](scripts/init.sql) if you want to pre-create the
schema by hand (e.g. `sqlite3 data/verdaccio.db < scripts/init.sql`).

Note: SQLite access relies on the native module `better-sqlite3`. Its install
script is allowed in `pnpm-workspace.yaml`; if you vendor dependencies or ignore
build scripts, compile it manually after install.

## Database setup

Full step-by-step guide (config.yaml, smoke tests, backup, troubleshooting):
see [doc/deployment.md](doc/deployment.md).

## Data model

| table | purpose |
| --- | --- |
| `users` | accounts; `username`, `password`, `role` (`admin`/`user`) |
| `groups` | named groups owned by a user |
| `group_users` | user-group membership (`role` defaults to `owner`) |
| `group_scopes` / `group_scopes_users` | per-group scope permissions |
| `packages` | per-package registration (`name` + `scope` unique) |
| `packages_access` | grants: one row per package/user or package/group |

## Project structure

```
src/
├── index.ts      # entry: re-exports the plugin and PLUGIN_KEY
├── plugin.ts     # AuthSqlitePlugin: authenticate / allow_* / adduser / changePassword
├── db.ts         # SqliteStore: better-sqlite3 connection and all SQL access
├── schema.ts     # SCHEMA_SQL: idempotent DDL applied on open
├── roles.ts      # admin/user role constants shared with the CLI
└── password.ts   # hashPassword(): PBKDF2 policy
scripts/
├── users.mjs     # local admin CLI: pnpm user:add / list / get / passwd / set-role / remove
└── init.sql      # manual schema initialization (same DDL as src/schema.ts)
```

## Authorization rules

- `authenticate` verifies the PBKDF2 hash and returns the names of the user's
  groups, exactly like other Verdaccio auth plugins.
- `allow_access` / `allow_publish` / `allow_unpublish` share one rule: a package
  that has no `packages_access` rows is available to any authenticated user; once
  a package has grants, access requires either a direct user grant or membership
  in a granted group. Anonymous callers are always rejected.
- `adduser` refuses duplicate usernames and always registers plain `user`
  accounts (least privilege).
- `changePassword` verifies the old password before storing the new one.

## Account management

Local CLI (shipped with the source repository, not the npm package), authorized
by the `admin` role stored in the database:

```bash
export AUTH_SQLITE_PASSWORD_SECRET=<same secret as config.yaml>
pnpm user:add alice            # first user in an empty DB becomes admin
pnpm user:list --as alice      # verifies alice's credentials, then lists
```

See [doc/deployment.md](doc/deployment.md) §7 for the full command matrix.

## Development

```bash
pnpm install        # installs dependencies and builds lib/
pnpm build          # tsc -> lib/
pnpm test           # jest: plugin unit tests + real-SQLite integration tests
pnpm lint           # eslint
```

## License

MIT
