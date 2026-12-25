import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import type { D1DatabaseLike, D1PreparedStatementLike } from "../../src/worker/types";

export function createTestD1(): D1DatabaseLike {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec("PRAGMA foreign_keys = ON;");
  const schemaPath = resolve(process.cwd(), "migrations/0001_initial.sql");
  sqlite.exec(readFileSync(schemaPath, "utf8"));

  return {
    prepare(query: string): D1PreparedStatementLike {
      let bound: SQLInputValue[] = [];
      const stmt: D1PreparedStatementLike = {
        bind(...values: unknown[]) {
          bound = values.map((v) =>
            v === undefined ? null : (v as SQLInputValue),
          );
          return stmt;
        },
        async first<T = Record<string, unknown>>() {
          const row = sqlite.prepare(query).get(...bound) as T | undefined;
          return row ?? null;
        },
        async all<T = Record<string, unknown>>() {
          const rows = sqlite.prepare(query).all(...bound) as T[];
          return { results: rows };
        },
        async run() {
          const info = sqlite.prepare(query).run(...bound);
          return {
            success: true,
            meta: { changes: Number(info.changes ?? 0) },
          };
        },
      };
      return stmt;
    },
  };
}
