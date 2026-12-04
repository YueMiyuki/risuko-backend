import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { applyMigrations, migrationNames } from "./d1.mjs";

function describe(sqlite) {
	const tables = {};
	const names = sqlite
		.prepare(
			"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
		)
		.all();
	for (const { name } of names) {
		tables[name] = sqlite
			.prepare(
				`SELECT name, type, "notnull", dflt_value, pk > 0 AS pk FROM pragma_table_info('${name}') ORDER BY name`,
			)
			.all()
			.map((column) => ({ ...column }));
	}
	const indexes = {};
	const rows = sqlite
		.prepare(
			"SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL ORDER BY name",
		)
		.all();
	for (const { name, sql } of rows) {
		indexes[name] = sql
			.replace(/\s+/g, " ")
			.replace(/ IF NOT EXISTS/i, "")
			.replace(/\s*\(\s*/g, "(")
			.trim();
	}
	return { tables, indexes };
}

test("a fresh database gets every table from the migrations alone", () => {
	const fresh = new DatabaseSync(":memory:");
	applyMigrations(fresh);
	assert.deepEqual(Object.keys(describe(fresh).tables), [
		"auth_handoffs",
		"magic_link_tokens",
		"sessions",
		"settings",
		"share_sessions",
		"users",
	]);
});

test("pending migrations bring the production schema to the fresh one", () => {
	const fresh = new DatabaseSync(":memory:");
	applyMigrations(fresh);

	const production = new DatabaseSync(":memory:");
	production.exec(
		readFileSync(
			new URL("./fixtures/production-schema.sql", import.meta.url),
			"utf8",
		),
	);
	const applied = JSON.parse(
		readFileSync(
			new URL("./fixtures/production-applied.json", import.meta.url),
			"utf8",
		),
	);
	const pending = migrationNames().filter((name) => !applied.includes(name));
	assert.deepEqual(pending, [
		"0000_init.sql",
		"0004_drop_duplicate_device_code_index.sql",
		"0005_login_hardening.sql",
		"0006_sync_revisions.sql",
		"0007_query_indexes.sql",
	]);
	applyMigrations(production, pending);

	assert.deepEqual(describe(production), describe(fresh));
});

test("the init migration changes nothing on a database that already has data", () => {
	const production = new DatabaseSync(":memory:");
	production.exec(
		readFileSync(
			new URL("./fixtures/production-schema.sql", import.meta.url),
			"utf8",
		),
	);
	const before = describe(production);
	applyMigrations(production, ["0000_init.sql"]);
	assert.deepEqual(describe(production), before);
});
