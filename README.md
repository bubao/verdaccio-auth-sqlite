# verdaccio-auth-sqlite

[![npm version](https://img.shields.io/npm/v/verdaccio-auth-sqlite.svg)](https://www.npmjs.com/package/verdaccio-auth-sqlite) [![npm license](https://img.shields.io/npm/l/verdaccio-auth-sqlite.svg)](https://www.npmjs.com/package/verdaccio-auth-sqlite) [![node](https://img.shields.io/node/v/verdaccio-auth-sqlite.svg)](https://www.npmjs.com/package/verdaccio-auth-sqlite)

English | [简体中文](README.zh-CN.md)

Verdaccio authentication backed by a single SQLite file. Users, groups, per-package grants, login lockout, audit trail and one-time invite codes all live in one database opened directly through `better-sqlite3` — no external database, no generator, no migration step.

The package also ships a browser admin console served by its own middleware under `/admin-sqlite/` (the REST API lives at `/admin-sqlite/api`). It does not occupy the `theme` slot, so the default `@verdaccio/ui-theme` stays in place and both surfaces coexist on Verdaccio 6 and 7.

## Features

- **SQLite as the only state**: accounts, groups, package grants, lockout counters and audit events in one file; an empty database becomes ready automatically (idempotent DDL on open).
- **PBKDF2 password hashing**: per-user random salt plus an optional secret pepper, constant-time verification, legacy hashes still accepted.
- **Brute-force protection**: persistent failure counters and a lock window shared by npm login and the admin HTTP API (`max_login_failures`, `lockout_minutes`).
- **Per-package authorization**: unregistered packages stay open to any authenticated user; once a package has grants, access requires a direct user grant or membership in a granted group. Grants may use `@scope/*` wildcards, and `default_policy: deny` flips the fallback to an allowlist.
- **Audit trail**: authentication outcomes, registrations, password changes and denials, with export and prune tooling.
- **i18n built in**: `zh-CN` / `en-US` message catalogs, lenient locale parsing, and an auto-discovered `./locales` directory (YAML or JSON, dotted keys or nested objects) that lets you rewrite any message without touching code; plugins, CLI and errors share the same catalog.
- **Two management surfaces**: a framework-agnostic REST API under `/admin-sqlite/api` and a bundled browser console at `/admin-sqlite/` that leaves the default web UI untouched.
- **Ops tooling in the source repository**: user/group/grant/invite/import-export CLI, online hot backup via `VACUUM INTO`, security status and npm token listing.

## Requirements

- Node.js ^20.19 || ^22.12 || >=24 (toolchain baseline; Node 18 is not supported)
- Verdaccio 6.x or 7.x — both are covered by the end-to-end suite (`examples/e2e/run.mjs`), which is verified against 6.11.5 and 7.2.0 in CI
- pnpm for this repository (pnpm workspaces settings)

## Install

```bash
pnpm add verdaccio-auth-sqlite            # auth plugin + admin REST API + bundled web console
```

The console is served by this package; no separate theme package is required.

## Quick start

```yaml
# config.yaml
storage: ./storage
plugins: ./plugins # default plugin directory; omit when installed globally

auth:
    auth-sqlite:
        url: file:/opt/verdaccio/data/verdaccio.db
        password_secret: change-me-to-a-long-random-string

middlewares:
    auth-sqlite:
        enabled: true # mounts /admin-sqlite console + REST API (default: true)
```

```bash
# first boot: create the initial administrator locally (source repository)
export AUTH_SQLITE_PASSWORD_SECRET=change-me-to-a-long-random-string
pnpm user:add alice          # the first account in an empty database becomes admin

npm adduser --registry http://localhost:4873
```

Browse to `/admin-sqlite/` for the console and `/admin-sqlite/api/*` for the REST API; the default Verdaccio web UI remains available at `/`.

## Configuration reference

| option | default | description |
| --- | --- | --- |
| `url` | required | Single source of truth for the database location. The `file:` prefix is optional and stripped internally; relative paths resolve from the Verdaccio process cwd, so production should use absolute paths. |
| `password_secret` | `''` | Pepper mixed into every PBKDF2 hash. Each account also gets its own random salt (`v1$<iterations>$<salt>$<digest>`), so identical passwords never produce identical hashes. Empty is allowed but production should set a long random value. |
| `password_iterations` | `10000` | PBKDF2 work factor; must be a positive integer, invalid values fall back to the default. |
| `allow_registration` | `true` | When `false`, remote `npm adduser` is rejected unless the submitted password is a valid one-time invite code (`invite:create`). Local admin creation always works. |
| `max_login_failures` | `5` | Consecutive failures before the account is locked; only existing accounts are counted; `0` disables the feature. |
| `lockout_minutes` | `15` | Lock duration in minutes. |
| `audit_enabled` | `true` | Write authentication outcomes, registrations, password changes and denials to `audit_events`; write failures never affect the main flow. |
| `password_policy` | — | Optional strength rules for `adduser` / `changePassword`: `min_length`, `require_mixed_case`, `require_number` (all optional, unconfigured rules are not enforced). |
| `password_max_age_days` | `0` | Password lifetime in days; `0` means never expire. Expired logins are refused until the password is changed (`auth.expired` audit event). |
| `locale` | `zh-CN` | Plugin logs / callback messages and the CLI language: `zh-CN`, `en-US`, or any tag registered through a locale directory. Lenient parsing (`zh`, `zh_CN`, `zh-Hans`, `EN-us`); unknown values fall back to `zh-CN`. |
| `locale_dir` | `./locales` | Directory of custom catalogs, merged on top of the built-ins. Defaults to `locales/` under the Verdaccio process cwd and is loaded automatically when present (no config needed; a missing default directory is not an error). Supports `<tag>.json`, `<tag>.yaml`/`.yml` and CJS `<tag>.js`/`.cjs`; a new filename becomes a new selectable language. An explicitly configured directory that cannot be read still fails startup. |
| `messages` | — | Inline overrides as dotted keys (or nested objects) under `auth.auth-sqlite`; highest priority, layered over any locale file. |
| `middleware_enabled` | — | Takes precedence over `middlewares.auth-sqlite.enabled`; `false` unmounts `/admin-sqlite` without touching authentication. |
| `default_policy` | `'allow'` | Fallback for packages that match no grant entry: `allow` admits any authenticated user (default); `deny` turns it into an allowlist that only admits registered packages carrying grants. Anonymous callers are always rejected either way. |
| `locale_check` | `off` | Validates custom / inline catalogs against the built-in key set at startup: `warn` logs each unknown key, `error` aborts startup. Missing keys are never reported. |

Custom catalog example — YAML (equally valid as JSON with dotted keys):

```yaml
# locales/fr-FR.yaml   (process cwd: ./locales is picked up automatically)
error:
    generic: 'Une erreur est survenue, réessayez plus tard'
cli:
    error:
        limit_positive: 'limit doit être un entier positif'
```

Use it with `locale: fr-FR` (plugin) or `--locale fr-FR` / `AUTH_SQLITE_LOCALE=fr-FR` (CLI); the CLI can also point at a directory per run with `--locale-dir <dir>`. Keys not overridden fall back to the built-in Chinese catalog, so a one-line rewrite is enough. From the source repository you can audit your catalogs with `pnpm locale:check ./locales --strict` (unknown or missing keys exit non-zero) and export a merged catalog with `pnpm locale:dump fr-FR`. Set `locale_check: warn|error` to list (or reject) unknown keys at plugin startup.

The database opens on plugin startup and applies an idempotent DDL, so an empty file becomes ready automatically — there is no `DATABASE_URL`, `.env`, generator or migrate step. The same DDL is available as [scripts/init.sql](scripts/init.sql) for manual pre-creation (`sqlite3 data/verdaccio.db < scripts/init.sql`).

> **Note** — SQLite access relies on the native module `better-sqlite3`. Its install script is allowed in `pnpm-workspace.yaml`; if you vendor dependencies or ignore build scripts, compile it manually after install.

## Authorization rules

- `authenticate` verifies the PBKDF2 hash and returns the names of the user's groups, exactly like other Verdaccio auth plugins.
- `allow_access` / `allow_publish` / `allow_unpublish` share one rule: a package that matches no grant entry (exact name or `@scope/*`) is governed by `default_policy` (`allow` by default, `deny` for allowlist mode); once a matching entry has grants, access requires either a direct user grant or membership in a granted group, and any matching entry counts. Anonymous callers are always rejected.
- **Keep authorization in this plugin.** The plugin's `packages` / `packages_access` tables are the recommended single source of truth. Verdaccio itself still applies a fallback when a plugin denies: `@verdaccio/auth` rolls to its built-in `allow_action`, which reads the legacy top-level `packages:` ACL from `config.yaml` (source: `@verdaccio/auth@8.1.10/build/utils.mjs` and `auth.mjs`, shipped as the auth layer for both Verdaccio 6.11.x and 7.x). So a leftover `packages:` block can still admit a caller the plugin refused. Grant-only through this plugin (or clear the top-level ACL) so the two do not disagree; the plugin granting access always short-circuits the fallback.
- `adduser` refuses duplicate usernames and always registers plain `user` accounts (least privilege). With `allow_registration: false` the submitted password must be an unused, unexpired invite code; the account is created and the code is atomically marked used (a lost race rolls the account back).
- `changePassword` verifies the old password before storing the new one.

## Management

### Web UI

The console is a no-build ES module SPA bundled in this package (`src/admin/static`, published under `lib/src/admin/static`) and served by the plugin middleware at `/admin-sqlite/`. Because it lives on that sub-path rather than in the `theme` slot, it coexists with `@verdaccio/ui-theme` and works behind a reverse proxy `url_prefix` (the SPA derives its base path from the injected options or from `location.pathname`). It talks to the REST API described below.

### Admin REST API

Mounted under `/admin-sqlite` by `middlewares.auth-sqlite.enabled` (default `true`), guarded by HTTP Basic Auth against the `admin` role stored in the database, and protected by the same failure counters as npm login. A host-authenticated identity (`req.remote_user`, e.g. a token issued at the npm login endpoint) is accepted too, which is how the web console calls it on Verdaccio 7+. Covers users, groups, package grants, invites and audit queries.

### Local CLI (source repository)

The `scripts/users.mjs` command line ships with this repository, not the npm package. It is authorized by the `admin` role stored in the database:

```bash
export AUTH_SQLITE_PASSWORD_SECRET=<same secret as config.yaml>
pnpm user:add alice            # first user in an empty DB becomes admin
pnpm user:list --as alice      # verifies alice's credentials, then lists
```

| area | commands |
| --- | --- |
| users | `user:add` `user:list` `user:get` `user:passwd` `user:set-role` `user:disable` `user:enable` `user:remove` `user:export` `user:import` |
| groups | `group:add` `group:rename` `group:remove` `group:list` `group:members` `group:add-member` `group:remove-member` |
| package grants | `grant` `revoke` `pkg:list` |
| audit | `audit:list` `audit:export` `audit:prune` |
| backup & security | `db:backup` `db:restore` `security:status` `tokens:list` |
| invites | `invite:create` `invite:list` `invite:revoke` |

```bash
pnpm db:backup ./backup-$(date +%F).db --as alice          # online hot backup (VACUUM INTO)
pnpm db:restore ./backup-2026-12-19.db --as alice         # restore into --db (integrity_check first)
pnpm security:status --as alice                             # accounts with failures / locks
pnpm tokens:list bob --storage ./storage --as alice        # npm tokens of bob
pnpm audit:prune --before 2026-01-01 --as alice            # drop old audit rows
pnpm invite:create --note "for contractor" --expires-in 7 --as alice
```

All CLI messages (help, prompts, errors, success output) go through the same i18n catalog as the plugin. Language resolution for the CLI is `--locale <tag>` > `AUTH_SQLITE_LOCALE` > `zh-CN`, and the locale directory defaults to `./locales` under the cwd just like the plugin. Two catalog helpers ship with the repository: `pnpm locale:check [dir] [--strict]` diffs a directory against the built-in keys (unknown keys always fail, missing keys fail with `--strict`) and `pnpm locale:dump [tag] [--out file]` prints the merged catalog.

Removing an account does not by default purge its already-issued npm tokens (they live in `<storage>/.token-db.json`, outside this plugin's database). Use `pnpm user:remove <username> --purge-tokens <storage-dir>` to revoke them with the account; see [doc/security.md](doc/security.md) §8.

Disabling an account (`pnpm user:disable <username> --as <admin>`) is reversible and lighter than deletion: it stamps `users.disabled_at`, after which both npm login and admin API calls are rejected for that account (no failure counter, no lockout), while grants, group memberships and audit history stay intact. `user:enable` clears the stamp. The last enabled administrator cannot be disabled, mirroring the delete/downgrade guard. Equivalent REST endpoints exist under `/admin-sqlite/api/users/<username>/disable|enable`; see [doc/deployment.md](doc/deployment.md) §6.

Restoring is done with `pnpm db:restore <source> --db file:<path>`: the source is opened read-only and must pass `PRAGMA integrity_check`, then it replaces the target via a same-directory temp file and atomic rename. Restoring onto an existing database requires `--force` plus valid admin credentials; a leftover `-wal`/`-shm` next to the target is rejected as evidence the service is still running. A full stop-backup-lose-restore-smoke drill script is in [doc/deployment.md](doc/deployment.md) §7.1–§7.2.

Changing a password needs either the web UI (logged-in account settings, goes through `changePassword`) or an admin reset (`pnpm user:passwd <username> --as <admin>`, no old password).

Moving here from another backend? [doc/migration.md](doc/migration.md) covers importing accounts from `verdaccio-sqlite` (same PBKDF2 parameters, hashes carry over), htpasswd / the official `@verdaccio/auth` stack (passwords must be reset), plus group/grant rebuild, grey-rollout and rollback.

## Data model

| table | purpose |
| --- | --- |
| `users` | accounts; `username`, `password`, `role` (`admin`/`user`), nullable `disabled_at` (account disabled stamp) |
| `groups` | named groups owned by a user |
| `group_users` | user-group membership (one row per member; the owner lives on `groups.owner_id`) |
| `packages` | per-package registration (`name` + `scope` unique) |
| `packages_access` | grants: one row per package/user or package/group; `package_id` has an `ON DELETE CASCADE` foreign key to `packages` |
| `login_attempts` | failure counters and lock deadlines (anti brute-force, see [doc/security.md](doc/security.md) §9) |
| `audit_events` | audit trail (auth outcomes, registrations, password changes, denials) |
| `invites` | one-time invite codes used for controlled registration when `allow_registration: false` |

## Documentation

| document | contents |
| --- | --- |
| [doc/configuration.md](doc/configuration.md) | configuration reference and REST API contract |
| [doc/deployment.md](doc/deployment.md) | step-by-step deployment: config, smoke tests, backup, troubleshooting |
| [doc/migration.md](doc/migration.md) | migrating users in from `verdaccio-sqlite` / htpasswd / the official auth plugin |
| [doc/security.md](doc/security.md) | security notes (token lifecycle §8, lockout §9, and more) |
| [doc/benchmarks.md](doc/benchmarks.md) | measured auth QPS / audit cost / query plans and supply-chain audit |
| [doc/architecture.md](doc/architecture.md) | module responsibilities and request flow |
| [examples/](examples/) | reusable `config.yaml`, Docker Compose template, E2E runner |
| [CONTRIBUTING.md](CONTRIBUTING.md) | development and release workflow |
| [CHANGELOG.md](CHANGELOG.md) | release history |

## Docker Compose

A one-command template lives in `examples/`: `docker compose up -d --build` (port 4873, SQLite persisted in a named volume). See [examples/README.md](examples/README.md).

## Development

```bash
pnpm install        # installs dependencies and builds lib/
pnpm build          # tsc -> lib/
pnpm test           # jest: plugin unit tests + real-SQLite integration tests
pnpm lint           # eslint
```

Publishing runs `prepublishOnly` automatically: lint + 100 % coverage gate + build + `npm pack --dry-run`. CI does not publish: `.github/workflows/release.yml` verifies on `v*` tags that the tag matches `package.json` and that the pack contains only `lib/`; the actual `npm publish` is run manually by a maintainer against the official registry. See [CONTRIBUTING.md](CONTRIBUTING.md) §6.

## License

MIT — see [LICENSE](LICENSE).
