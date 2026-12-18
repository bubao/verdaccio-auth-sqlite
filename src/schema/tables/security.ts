/** login_attempts / audit_events 表：防爆破计数与审计事件流 */
export const SECURITY_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS "login_attempts" (
    "username" TEXT NOT NULL PRIMARY KEY,
    "fails" INTEGER NOT NULL DEFAULT 0,
    "locked_until" INTEGER,
    "updated_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS "audit_events" (
    "id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    "event" TEXT NOT NULL,
    "username" TEXT,
    "package" TEXT,
    "detail" TEXT,
    "created_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);`;
