import { readdirSync, readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

const MIGRATIONS = new URL("../migrations/", import.meta.url);

export function migrationNames() {
	return readdirSync(MIGRATIONS)
		.filter((name) => name.endsWith(".sql"))
		.sort();
}

export function applyMigrations(sqlite, names = migrationNames()) {
	for (const name of names) {
		sqlite.exec(readFileSync(new URL(name, MIGRATIONS), "utf8"));
	}
}

const RETURNS_ROWS = /^\s*(SELECT|WITH)\b|\bRETURNING\b/i;

export function openDb(sqlite = new DatabaseSync(":memory:")) {
	sqlite.exec("PRAGMA foreign_keys = ON");
	if (!sqlite.prepare("SELECT 1 FROM sqlite_master LIMIT 1").get()) {
		applyMigrations(sqlite);
	}
	const prepare = (sql) => {
		let args = [];
		const run = () => {
			if (RETURNS_ROWS.test(sql)) {
				return { results: sqlite.prepare(sql).all(...args), meta: {} };
			}
			const result = sqlite.prepare(sql).run(...args);
			return { results: [], meta: { changes: Number(result.changes) } };
		};
		const statement = {
			bind(...values) {
				args = values;
				return statement;
			},
			async first() {
				return sqlite.prepare(sql).get(...args) ?? null;
			},
			async run() {
				return run();
			},
			async all() {
				return { results: sqlite.prepare(sql).all(...args) };
			},
			execute: run,
		};
		return statement;
	};
	return {
		sqlite,
		prepare,
		async batch(statements) {
			sqlite.exec("BEGIN");
			try {
				const results = statements.map((statement) => statement.execute());
				sqlite.exec("COMMIT");
				return results;
			} catch (err) {
				sqlite.exec("ROLLBACK");
				throw err;
			}
		},
	};
}
