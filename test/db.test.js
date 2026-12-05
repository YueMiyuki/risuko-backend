import assert from "node:assert/strict";
import test from "node:test";
import {
	cleanupExpired,
	createAuthHandoff,
	createMagicLinkToken,
	createShareSession,
	createUser,
	deleteSettings,
	generateDeviceCode,
	generateOTP,
	getSettings,
	getShareSessionById,
	getUserBySessionToken,
	liveMagicLink,
	redeemAuthHandoff,
	resolveShareSessionById,
	revokeShareBySession,
	SHARE_RETRY_SECONDS,
	sameText,
	signInUser,
	writeSettings,
} from "../src/db.ts";
import { openDb } from "./d1.mjs";

test("generateOTP does not depend on Math.random", () => {
	const originalRandom = Math.random;
	Math.random = () => {
		throw new Error("Math.random should not be called");
	};

	try {
		const code = generateOTP();
		assert.match(code, /^\d{6}$/);
	} finally {
		Math.random = originalRandom;
	}
});

test("createUser returns the inserted row without a follow-up read", async () => {
	const originalNow = Date.now;
	Date.now = () => 1_700_000_000_000;

	let prepareCalls = 0;
	const db = {
		prepare(sql) {
			prepareCalls += 1;
			assert.equal(prepareCalls, 1, `unexpected extra query: ${sql}`);
			return {
				bind() {
					return this;
				},
				async run() {
					return { meta: { changes: 1 } };
				},
			};
		},
	};

	try {
		const user = await createUser(db, { email: "hello@example.com" });
		assert.equal(prepareCalls, 1);
		assert.deepEqual(user, {
			id: user.id,
			email: "hello@example.com",
			github_id: null,
			github_username: null,
			created_at: 1_700_000_000,
		});
	} finally {
		Date.now = originalNow;
	}
});

test("getUserBySessionToken uses one joined lookup", async () => {
	let prepareCalls = 0;
	let capturedSql = "";

	const db = {
		prepare(sql) {
			prepareCalls += 1;
			capturedSql = sql;
			return {
				bind() {
					return this;
				},
				async first() {
					return {
						id: "user_123",
						email: "hello@example.com",
						github_id: null,
						github_username: null,
						created_at: 1_700_000_000,
					};
				},
			};
		},
	};

	const user = await getUserBySessionToken(db, "session_token");

	assert.equal(prepareCalls, 1);
	assert.match(capturedSql, /JOIN users/i);
	assert.deepEqual(user, {
		id: "user_123",
		email: "hello@example.com",
		github_id: null,
		github_username: null,
		created_at: 1_700_000_000,
	});
});

test("cleanupExpired batches all deletes into one round trip", async () => {
	const sqlCalls = [];
	let batchCalls = 0;

	const db = {
		prepare(q) {
			return {
				bind() {
					sqlCalls.push(q);
					return this;
				},
			};
		},
		async batch(statements) {
			batchCalls += 1;
			assert.equal(statements.length, 4);
			return [
				{ meta: { changes: 1 } },
				{ meta: { changes: 2 } },
				{ meta: { changes: 3 } },
				{ meta: { changes: 4 } },
			];
		},
	};

	const counts = await cleanupExpired(db);

	assert.equal(batchCalls, 1);
	assert.match(
		sqlCalls[0],
		/DELETE FROM magic_link_tokens WHERE created_at <= \?/,
	);
	assert.deepEqual(counts, {
		magicLinkTokens: 1,
		sessions: 2,
		shareSessions: 3,
		authHandoffs: 4,
	});
});

test("generateDeviceCode produces unambiguous fixed-length codes", () => {
	const code = generateDeviceCode();
	assert.equal(code.length, 8);
	// Crockford base32 alphabet excludes I, L, O, U and lowercase.
	assert.match(code, /^[0-9A-HJKMNP-TV-Z]{8}$/);
});

test("createShareSession inserts once and returns the row", async () => {
	const originalNow = Date.now;
	Date.now = () => 1_700_000_000_000;

	let prepareCalls = 0;
	let insertSql = "";
	const db = {
		prepare(sql) {
			prepareCalls += 1;
			insertSql = sql;
			return {
				bind() {
					return this;
				},
				async run() {
					return { meta: { changes: 1 } };
				},
			};
		},
	};

	try {
		const session = await createShareSession(db, {
			ticket: "blob-ticket",
			fileMeta: JSON.stringify([{ name: "a.bin", size: 10 }]),
			userId: null,
			expiresAt: 1_700_003_600,
		});
		assert.equal(prepareCalls, 1);
		assert.match(insertSql, /INSERT INTO share_sessions/);
		assert.equal(session.direction, "send");
		assert.equal(session.ticket, "blob-ticket");
		assert.equal(session.expires_at, 1_700_003_600);
		assert.equal(session.created_at, 1_700_000_000);
		assert.match(session.device_code, /^[0-9A-HJKMNP-TV-Z]{8}$/);
	} finally {
		Date.now = originalNow;
	}
});

test("createShareSession retries on a device-code collision", async () => {
	let runCalls = 0;
	const db = {
		prepare() {
			return {
				bind() {
					return this;
				},
				async run() {
					runCalls += 1;
					if (runCalls === 1) {
						throw new Error(
							"UNIQUE constraint failed: share_sessions.device_code",
						);
					}
					return { meta: { changes: 1 } };
				},
			};
		},
	};

	const session = await createShareSession(db, {
		ticket: "blob-ticket",
		expiresAt: 1_700_003_600,
	});
	assert.equal(runCalls, 2);
	assert.equal(session.direction, "send");
	assert.equal(session.ticket, "blob-ticket");
});

function shareDb() {
	const db = openDb();
	for (const id of ["owner", "peer"]) {
		db.sqlite
			.prepare("INSERT INTO users (id, email) VALUES (?, ?)")
			.run(id, `${id}@example.com`);
	}
	return db;
}

const hour = () => Math.floor(Date.now() / 1000) + 3600;

test("a share code can be looked up again for two minutes, then is gone", async () => {
	const db = shareDb();
	const session = await createShareSession(db, {
		ticket: "blob-ticket",
		userId: "owner",
		expiresAt: hour(),
	});
	const code = session.device_code.toLowerCase();

	const first = await resolveShareSessionById(db, code, "peer");
	assert.equal(first?.ticket, "blob-ticket");
	const retry = await resolveShareSessionById(db, session.id, "peer");
	assert.equal(retry?.resolved_at, first.resolved_at);

	db.sqlite
		.prepare("UPDATE share_sessions SET resolved_at = resolved_at - ?")
		.run(SHARE_RETRY_SECONDS);
	assert.equal(await resolveShareSessionById(db, code, "peer"), null);
	assert.equal(await resolveShareSessionById(db, code, "owner"), null);
	assert.equal(await getShareSessionById(db, code), null);
	assert.equal((await cleanupExpired(db)).shareSessions, 1);
});

test("the owner reading a share code does not start its countdown", async () => {
	const db = shareDb();
	const session = await createShareSession(db, {
		ticket: "blob-ticket",
		userId: "owner",
		expiresAt: hour(),
	});
	const own = await resolveShareSessionById(db, session.id, "owner");
	assert.equal(own?.ticket, "blob-ticket");
	assert.equal(own.resolved_at, null);
	assert.equal((await cleanupExpired(db)).shareSessions, 0);
});

test("an expired share code is refused", async () => {
	const db = shareDb();
	const session = await createShareSession(db, {
		ticket: "blob-ticket",
		userId: "owner",
		expiresAt: 1,
	});
	assert.equal(
		await resolveShareSessionById(db, session.device_code, "peer"),
		null,
	);
});

test("a settings write is refused when it is based on an older revision and rev stays monotonic across delete", async () => {
	const db = shareDb();
	const write = (data, baseRev) =>
		writeSettings(db, "owner", "general", data, baseRev, 1_700_000_000);
	const created = await write("{}", 0);
	assert.ok(created >= 1_700_000_000);
	assert.equal(await write('{"a":1}', 0), null);
	const updated = await write('{"a":1}', created);
	assert.equal(updated, created + 1);
	assert.equal(await write('{"a":2}', created), null);

	const [row] = await getSettings(db, "owner", "general");
	assert.deepEqual([row.data, row.rev], ['{"a":1}', updated]);

	await deleteSettings(db, "owner", "general");
	const recreated = await write('{"a":3}', updated);
	assert.ok(recreated > updated);
	assert.notEqual(recreated, created);
});

test("revokeShareBySession revokes by id or device code for owner only and forbids null-owner shares", async () => {
	const db = shareDb();
	const ownerSignIn = await signInUser(db, "owner", `${"c1".repeat(21)}a`);
	const peerSignIn = await signInUser(db, "peer", `${"c2".repeat(21)}b`);

	const byCode = await createShareSession(db, {
		ticket: "t1",
		userId: "owner",
		expiresAt: hour(),
	});
	const byId = await createShareSession(db, {
		ticket: "t2",
		userId: "owner",
		expiresAt: hour(),
	});
	const unowned = await createShareSession(db, {
		ticket: "t3",
		userId: null,
		expiresAt: hour(),
	});

	assert.equal(
		await revokeShareBySession(db, "invalid-token", byCode.device_code),
		"unauthorized",
	);
	assert.equal(
		await revokeShareBySession(db, peerSignIn.token, byCode.device_code),
		"forbidden",
	);
	assert.equal(
		await revokeShareBySession(db, peerSignIn.token, byId.id),
		"forbidden",
	);
	assert.equal(
		await revokeShareBySession(db, ownerSignIn.token, unowned.id),
		"forbidden",
	);
	assert.equal(
		await revokeShareBySession(db, ownerSignIn.token, unowned.device_code),
		"forbidden",
	);
	assert.ok(await getShareSessionById(db, byCode.device_code));
	assert.ok(await getShareSessionById(db, unowned.id));

	assert.equal(
		await revokeShareBySession(
			db,
			ownerSignIn.token,
			byCode.device_code.toLowerCase(),
		),
		"ok",
	);
	assert.equal(await getShareSessionById(db, byCode.device_code), null);

	assert.equal(
		await revokeShareBySession(db, ownerSignIn.token, byId.id),
		"ok",
	);
	assert.equal(await getShareSessionById(db, byId.id), null);
});

test("session, magic-link, and handoff tokens are hashed at rest with legacy fallback and no pass-the-hash", async () => {
	const db = shareDb();
	const challenge = "a".repeat(43);

	const signedIn = await signInUser(db, "owner", challenge);
	const storedSession = db.sqlite
		.prepare("SELECT token FROM sessions WHERE user_id = 'owner'")
		.get().token;
	assert.match(storedSession, /^sha256:[0-9a-f]{64}$/);
	assert.notEqual(storedSession, signedIn.token);
	assert.equal((await getUserBySessionToken(db, signedIn.token))?.id, "owner");
	assert.equal(await getUserBySessionToken(db, storedSession), null);

	const legacyToken = "b".repeat(64);
	db.sqlite
		.prepare(
			"INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, 'peer', ?, 1)",
		)
		.run(legacyToken, hour());
	assert.equal((await getUserBySessionToken(db, legacyToken))?.id, "peer");

	const issued = await createMagicLinkToken(db, {
		email: "owner@example.com",
		code: "123456",
		expiresAt: hour(),
		challenge,
	});
	const storedMagic = db.sqlite
		.prepare("SELECT magic_token FROM magic_link_tokens WHERE id = ?")
		.get(issued.id).magic_token;
	assert.match(storedMagic, /^sha256:[0-9a-f]{64}$/);
	assert.notEqual(storedMagic, issued.magicToken);
	assert.ok(await liveMagicLink(db, issued.magicToken));
	assert.equal(await liveMagicLink(db, storedMagic), null);

	const handoff = await createAuthHandoff(db, "owner", challenge);
	const storedHandoff = db.sqlite
		.prepare("SELECT code FROM auth_handoffs WHERE user_id = 'owner'")
		.get().code;
	assert.match(storedHandoff, /^sha256:[0-9a-f]{64}$/);
	assert.notEqual(storedHandoff, handoff);
	assert.equal(await redeemAuthHandoff(db, storedHandoff, challenge), null);
	assert.equal(await redeemAuthHandoff(db, handoff, challenge), "owner");
});

test("sameText compares strings in constant time", async () => {
	assert.equal(await sameText("123456", "123456"), true);
	assert.equal(await sameText("123456", "123457"), false);
	assert.equal(await sameText("short", "much-longer"), false);
	assert.equal(await sameText("", ""), true);
});
