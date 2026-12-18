/** invites 表：一次性邀请码 */
export const INVITES_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS "invites" (
    "code" TEXT NOT NULL PRIMARY KEY,
    "note" TEXT,
    "used_at" DATETIME,
    "used_by" INTEGER,
    "expires_at" DATETIME,
    "created_by" INTEGER NOT NULL,
    "created_at" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "invites_used_by_fkey" FOREIGN KEY ("used_by") REFERENCES "users" ("id") ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT "invites_created_by_fkey" FOREIGN KEY ("created_by") REFERENCES "users" ("id") ON DELETE RESTRICT ON UPDATE CASCADE
);`;
