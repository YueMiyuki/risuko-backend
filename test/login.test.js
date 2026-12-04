import assert from "node:assert/strict";
import test from "node:test";
import {
	cleanupExpired,
	consumeLoginCode,
	createAuthHandoff,
	createEmailHandoff,
	createMagicLinkToken,
	createUser,
	LOGIN_CODES_PER_HOUR,
	LOGIN_EMAILS_PER_HOUR,
	LOGIN_EMAILS_PER_IP,
	LOGIN_EMAILS_PER_REQUESTER,
	liveMagicLink,
	OTP_MAX_ATTEMPTS,
	redeemAuthHandoff,
	releaseMagicLinkToken,
	signInUser,
	signInWithEmail,
} from "../src/db.ts";
import { openDb } from "./d1.mjs";

const future = () => Math.floor(Date.now() / 1000) + 600;

const VICTIM = "v".repeat(43);
const OUTSIDER = "o".repeat(43);

async function issue(
	db,
	email,
	code,
	challenge = VICTIM,
	requester = null,
	serviceBudget = undefined,
) {
	return createMagicLinkToken(db, {
		email,
		code,
		expiresAt: future(),
		challenge,
		requester,
		serviceBudget,
	});
}

async function flood(db, email, count) {
	const issued = [];
	for (let i = 0; i < count; i += 1) {
		issued.push(
			await issue(db, email, String(400000 + i), OUTSIDER, `outsider-${i}`),
		);
	}
	return issued;
}

const count = (db, table) =>
	db.sqlite.prepare(`SELECT COUNT(*) AS rows FROM ${table}`).get().rows;

test("a correct code is accepted once", async () => {
	const db = openDb();
	await issue(db, "A@b.com", "123456");
	assert.equal(await consumeLoginCode(db, "a@B.com", "123456", VICTIM), true);
	assert.equal(await consumeLoginCode(db, "a@b.com", "123456", VICTIM), false);
});

test("the correct code is refused once the attempt cap is spent", async () => {
	const db = openDb();
	await issue(db, "a@b.com", "123456");
	for (let i = 0; i < OTP_MAX_ATTEMPTS; i += 1) {
		assert.equal(
			await consumeLoginCode(db, "a@b.com", "000000", VICTIM),
			false,
		);
	}
	assert.equal(await consumeLoginCode(db, "a@b.com", "123456", VICTIM), false);
});

test("parallel guesses cannot exceed the attempt cap", async () => {
	const db = openDb();
	await issue(db, "a@b.com", "123456");
	const guesses = Array.from({ length: OTP_MAX_ATTEMPTS * 4 }, (_, i) =>
		consumeLoginCode(db, "a@b.com", String(200000 + i), VICTIM),
	);
	await Promise.all(guesses);
	const { attempts } = db.sqlite
		.prepare("SELECT attempts FROM magic_link_tokens WHERE email = ?")
		.get("a@b.com");
	assert.equal(attempts, OTP_MAX_ATTEMPTS);
});

test("an outsider's requests leave the owner's code and link working", async () => {
	const db = openDb();
	const mine = await issue(db, "a@b.com", "111111", VICTIM, "home");
	await flood(db, "a@b.com", LOGIN_CODES_PER_HOUR + 2);
	assert.ok(await liveMagicLink(db, mine.magicToken));
	assert.equal(
		await consumeLoginCode(db, "a@b.com", "111111", OUTSIDER),
		false,
	);
	assert.equal(await consumeLoginCode(db, "a@b.com", "111111", VICTIM), true);
});

test("past the code budget the owner still gets a working link without a code", async () => {
	const db = openDb();
	await flood(db, "a@b.com", LOGIN_CODES_PER_HOUR + 1);
	const mine = await issue(db, "a@b.com", "111111", VICTIM, "home");
	assert.equal(mine.code, null);
	assert.equal(await consumeLoginCode(db, "a@b.com", "111111", VICTIM), false);
	assert.deepEqual(await liveMagicLink(db, mine.magicToken), {
		email: "a@b.com",
		challenge: VICTIM,
		hasCode: false,
	});
});

test("code guesses against one address stay within the hourly budget", async () => {
	const db = openDb();
	await flood(db, "a@b.com", LOGIN_EMAILS_PER_HOUR);
	for (let i = 0; i < LOGIN_EMAILS_PER_HOUR * OTP_MAX_ATTEMPTS * 2; i += 1) {
		await consumeLoginCode(db, "a@b.com", "000000", OUTSIDER);
	}
	const { guesses } = db.sqlite
		.prepare(
			"SELECT SUM(attempts) AS guesses FROM magic_link_tokens WHERE code != ''",
		)
		.get();
	assert.equal(guesses, LOGIN_CODES_PER_HOUR * OTP_MAX_ATTEMPTS);
});

test("one requester cannot use up an address's hourly emails", async () => {
	const db = openDb();
	for (let i = 0; i < LOGIN_EMAILS_PER_REQUESTER; i += 1) {
		assert.ok(
			await issue(db, "a@b.com", String(300000 + i), OUTSIDER, "one-ip"),
		);
	}
	assert.equal(await issue(db, "a@b.com", "999999", OUTSIDER, "one-ip"), null);
	assert.ok(await issue(db, "a@b.com", "999999", VICTIM, "home"));
});

test("emails per address are capped and earlier links survive the cap", async () => {
	const db = openDb();
	const issued = await flood(db, "a@b.com", LOGIN_EMAILS_PER_HOUR);
	assert.ok(issued.every(Boolean));
	assert.equal(await issue(db, "a@b.com", "999999", VICTIM, "home"), null);
	assert.ok(await liveMagicLink(db, issued[0].magicToken));
	assert.ok(await issue(db, "other@b.com", "999999", VICTIM, "home"));
});

test("one requester cannot mail an unlimited number of addresses", async () => {
	const db = openDb();
	for (let i = 0; i < LOGIN_EMAILS_PER_IP; i += 1) {
		assert.ok(await issue(db, `user${i}@b.com`, "123456", OUTSIDER, "one-ip"));
	}
	assert.equal(
		await issue(db, "extra@b.com", "123456", OUTSIDER, "one-ip"),
		null,
	);
	assert.ok(await issue(db, "extra@b.com", "123456", OUTSIDER, "other-ip"));
});

test("requests without a known requester are only capped per address", async () => {
	const db = openDb();
	for (let i = 0; i < LOGIN_EMAILS_PER_HOUR; i += 1) {
		assert.ok(await issue(db, "a@b.com", String(300000 + i)));
	}
	assert.equal(await issue(db, "a@b.com", "999999"), null);
});

test("past the service-wide budget only existing accounts get an email", async () => {
	const db = openDb();
	await createUser(db, { email: "member@b.com" });
	for (let i = 0; i < 3; i += 1) {
		assert.ok(await issue(db, `new${i}@b.com`, "123456", OUTSIDER, null, 3));
	}
	assert.equal(
		await issue(db, "new9@b.com", "123456", OUTSIDER, null, 3),
		null,
	);
	assert.ok(await issue(db, "Member@b.com", "123456", VICTIM, null, 3));
	db.sqlite.prepare("UPDATE magic_link_tokens SET created_at = 1").run();
	assert.ok(await issue(db, "new9@b.com", "123456", OUTSIDER, null, 3));
});

test("any unexpired code sent to the same app is accepted and sign-in retires the rest", async () => {
	for (const [typed, other] of [
		["111111", "222222"],
		["222222", "111111"],
	]) {
		const db = openDb();
		await issue(db, "a@b.com", "111111", VICTIM, "home");
		await issue(db, "a@b.com", "222222", VICTIM, "home");
		assert.equal(await consumeLoginCode(db, "a@b.com", typed, VICTIM), true);
		assert.ok(await signInWithEmail(db, "a@b.com", VICTIM));
		assert.equal(await consumeLoginCode(db, "a@b.com", other, VICTIM), false);
	}
});

test("an undelivered email is refunded only when its code was never guessed", async () => {
	const db = openDb();
	const untouched = await issue(db, "a@b.com", "111111");
	await releaseMagicLinkToken(db, untouched.id);
	assert.equal(count(db, "magic_link_tokens"), 0);

	const guessed = await issue(db, "a@b.com", "222222");
	await consumeLoginCode(db, "a@b.com", "000000", VICTIM);
	await releaseMagicLinkToken(db, guessed.id);
	assert.equal(count(db, "magic_link_tokens"), 1);
	assert.equal(await liveMagicLink(db, guessed.magicToken), null);
	assert.equal(await consumeLoginCode(db, "a@b.com", "222222", VICTIM), false);
});

test("guesses taken while email delivery fails still count toward the budget", async () => {
	const db = openDb();
	for (let i = 0; i < LOGIN_EMAILS_PER_HOUR * 3; i += 1) {
		const issued = await issue(db, "a@b.com", "123456", OUTSIDER, `ip-${i}`);
		if (issued) {
			await consumeLoginCode(db, "a@b.com", "000000", OUTSIDER);
			await releaseMagicLinkToken(db, issued.id);
		}
	}
	const { guesses } = db.sqlite
		.prepare(
			"SELECT SUM(attempts) AS guesses FROM magic_link_tokens WHERE code != ''",
		)
		.get();
	assert.ok(guesses <= LOGIN_CODES_PER_HOUR * OTP_MAX_ATTEMPTS);
});

test("an expired code and link are refused", async () => {
	const db = openDb();
	const { magicToken } = await issue(db, "a@b.com", "123456");
	db.sqlite.prepare("UPDATE magic_link_tokens SET expires_at = 1").run();
	assert.equal(await liveMagicLink(db, magicToken), null);
	assert.equal(await consumeLoginCode(db, "a@b.com", "123456", VICTIM), false);
});

test("the link keeps working after the code attempts are spent", async () => {
	const db = openDb();
	const { magicToken } = await issue(db, "a@b.com", "123456");
	for (let i = 0; i < OTP_MAX_ATTEMPTS; i += 1) {
		await consumeLoginCode(db, "a@b.com", "000000", VICTIM);
	}
	assert.deepEqual(await liveMagicLink(db, magicToken), {
		email: "a@b.com",
		challenge: VICTIM,
		hasCode: false,
	});
});

test("a link issued without an app secret is no longer accepted", async () => {
	const db = openDb();
	const { magicToken } = await issue(db, "a@b.com", "123456");
	db.sqlite.prepare("UPDATE magic_link_tokens SET challenge = NULL").run();
	assert.equal(await liveMagicLink(db, magicToken), null);
});

test("pressing the link leaves the link and code usable until sign-in", async () => {
	const db = openDb();
	const { magicToken } = await issue(db, "a@b.com", "123456");
	const earlier = await issue(db, "a@b.com", "654321");
	const elsewhere = await createEmailHandoff(db, "a@b.com", VICTIM);
	await createEmailHandoff(db, "A@b.com", VICTIM);
	assert.equal(count(db, "users"), 1);
	assert.ok((await liveMagicLink(db, magicToken))?.hasCode);

	assert.equal(await consumeLoginCode(db, "a@b.com", "123456", VICTIM), true);
	const signedIn = await signInWithEmail(db, "a@b.com", VICTIM);
	assert.equal(signedIn?.user.email, "a@b.com");

	assert.equal(await liveMagicLink(db, magicToken), null);
	assert.equal(await liveMagicLink(db, earlier.magicToken), null);
	assert.equal(await consumeLoginCode(db, "a@b.com", "654321", VICTIM), false);
	assert.equal(await redeemAuthHandoff(db, elsewhere, VICTIM), null);
	assert.equal(count(db, "auth_handoffs"), 0);
});

test("a redeemed handoff retires the codes and links of the same sign-in", async () => {
	const db = openDb();
	const user = await createUser(db, { email: "a@b.com" });
	const { magicToken } = await issue(db, "a@b.com", "123456");
	const other = await issue(db, "a@b.com", "222222", OUTSIDER);
	const first = await createAuthHandoff(db, user.id, VICTIM);
	const second = await createAuthHandoff(db, user.id, VICTIM);
	assert.equal(await redeemAuthHandoff(db, first, "wrong"), null);
	assert.ok(await liveMagicLink(db, magicToken));

	assert.equal(await redeemAuthHandoff(db, first, VICTIM), user.id);
	const signedIn = await signInUser(db, user.id, VICTIM);
	assert.equal(signedIn?.user.id, user.id);

	assert.equal(await redeemAuthHandoff(db, second, VICTIM), null);
	assert.equal(await liveMagicLink(db, magicToken), null);
	assert.equal(await consumeLoginCode(db, "a@b.com", "123456", VICTIM), false);
	assert.ok(await liveMagicLink(db, other.magicToken));
});

test("a pressed link does not keep its code alive past the expiry", async () => {
	const db = openDb();
	const { magicToken } = await issue(db, "a@b.com", "123456");
	await createEmailHandoff(db, "a@b.com", VICTIM);
	db.sqlite.prepare("UPDATE magic_link_tokens SET expires_at = 1").run();
	assert.equal(await liveMagicLink(db, magicToken), null);
	assert.equal(await consumeLoginCode(db, "a@b.com", "123456", VICTIM), false);
});

test("signing in creates the account once and one session per sign-in", async () => {
	const db = openDb();
	const first = await signInWithEmail(db, "A@b.com", VICTIM);
	const second = await signInWithEmail(db, "a@b.com", OUTSIDER);
	assert.equal(first.user.id, second.user.id);
	assert.notEqual(first.token, second.token);
	assert.equal(count(db, "users"), 1);
	assert.equal(count(db, "sessions"), 2);

	assert.equal(await signInUser(db, "missing", VICTIM), null);
	assert.equal(count(db, "sessions"), 2);
});

test("a handoff redeems once and only with the matching challenge", async () => {
	const db = openDb();
	const user = await createUser(db, { email: "a@b.com" });
	const code = await createAuthHandoff(db, user.id, "right");
	assert.equal(await redeemAuthHandoff(db, code, "wrong"), null);
	assert.equal(await redeemAuthHandoff(db, "f".repeat(64), "right"), null);
	assert.equal(await redeemAuthHandoff(db, code, "right"), user.id);
	assert.equal(await redeemAuthHandoff(db, code, "right"), null);
});

test("an expired handoff cannot be redeemed and is swept", async () => {
	const db = openDb();
	const user = await createUser(db, { email: "a@b.com" });
	const code = await createAuthHandoff(db, user.id, "right");
	db.sqlite.prepare("UPDATE auth_handoffs SET expires_at = 1").run();
	assert.equal(await redeemAuthHandoff(db, code, "right"), null);
	const counts = await cleanupExpired(db);
	assert.equal(counts.authHandoffs, 1);
});

test("cleanup keeps recent rows so the issuance cap still counts them", async () => {
	const db = openDb();
	await issue(db, "a@b.com", "111111");
	await consumeLoginCode(db, "a@b.com", "111111", VICTIM);
	assert.equal((await cleanupExpired(db)).magicLinkTokens, 0);
	db.sqlite.prepare("UPDATE magic_link_tokens SET created_at = 1").run();
	assert.equal((await cleanupExpired(db)).magicLinkTokens, 1);
});
