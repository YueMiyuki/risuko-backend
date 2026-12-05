import "./resolve-ts.mjs";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { openDb } from "./d1.mjs";

const { default: worker } = await import("../src/index.ts");
const { SHARE_COPY_SCRIPT } = await import("../src/share.ts");

const ORIGIN = "https://api.example";
const SECRET = "s".repeat(43);
const OTHER_SECRET = "x".repeat(43);
const CLIENT = { "X-Risuko-Client": "2" };

function setup(overrides = {}) {
	const mail = [];
	const env = {
		DB: openDb(),
		EMAIL: {
			async send(message) {
				mail.push(message);
			},
		},
		EMAIL_FROM: "noreply@example.com",
		GITHUB_CLIENT_ID: "client",
		GITHUB_CLIENT_SECRET: "",
		APP_DEEP_LINK_SCHEME: "risuko",
		DISABLE_RATE_LIMIT: "1",
		...overrides,
	};
	const call = (path, init) =>
		worker.fetch(new Request(`${ORIGIN}${path}`, init), env);
	const post = (path, body, ip, headers = {}) =>
		call(path, {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				...(ip ? { "CF-Connecting-IP": ip } : {}),
				...headers,
			},
			body: typeof body === "string" ? body : JSON.stringify(body),
		});
	const lastMail = () => {
		const text = mail.at(-1).text;
		return {
			link: new URL(text.match(/https:\/\/\S+/)[0]),
			code: text.match(/\b\d{6}\b/)?.[0] ?? null,
		};
	};
	const confirm = (link) =>
		call("/auth/magic-link/callback", {
			method: "POST",
			headers: { "Content-Type": "application/x-www-form-urlencoded" },
			body: new URLSearchParams({ token: link.searchParams.get("token") }),
		});
	const postFrom = (origin, path, body) =>
		call(path, {
			method: "POST",
			headers: { "Content-Type": "application/json", Origin: origin },
			body: JSON.stringify(body),
		});
	const ask = (email, ip, secret = SECRET) =>
		post("/auth/magic-link", { email, challenge: challengeOf(secret) }, ip);
	const verify = (email, code, secret = SECRET) =>
		post("/auth/verify-otp", { email, code, secret }, undefined, CLIENT);
	const signIn = async (email) => {
		await ask(email);
		return (await verify(email, lastMail().code)).json();
	};
	const authed = (path, token, init = {}) =>
		call(path, {
			...init,
			headers: {
				Authorization: `Bearer ${token}`,
				"Content-Type": "application/json",
				...CLIENT,
				...init.headers,
			},
		});
	return {
		env,
		mail,
		call,
		post,
		postFrom,
		lastMail,
		confirm,
		ask,
		verify,
		signIn,
		authed,
	};
}

function stubGithub(t, { emails, emailsStatus = 200, id = 7, login = "octo" }) {
	const requested = [];
	t.mock.method(globalThis, "fetch", async (input) => {
		const url = String(input?.url ?? input);
		requested.push(url);
		if (url.endsWith("/login/oauth/access_token")) {
			return Response.json({
				access_token: "gh-token",
				token_type: "bearer",
				scope: "read:user,user:email",
			});
		}
		if (url.endsWith("/user/emails")) {
			return Response.json(emails ?? [], { status: emailsStatus });
		}
		if (url.endsWith("/user")) {
			return Response.json({ id, login });
		}
		throw new Error(`unexpected fetch ${url}`);
	});
	return requested;
}

async function githubSignIn(call, post, secret = OTHER_SECRET) {
	const started = await call(`/auth/github?challenge=${challengeOf(secret)}`);
	const state = new URL(started.headers.get("location")).searchParams.get(
		"state",
	);
	const cookie = started.headers.get("set-cookie").split(";")[0];
	const finished = await call(`/auth/github/callback?code=abc&state=${state}`, {
		headers: { Cookie: cookie },
	});
	if (finished.status !== 302) {
		return { finished, session: null };
	}
	const code = new URL(finished.headers.get("location")).searchParams.get(
		"code",
	);
	const exchanged = await post("/auth/exchange", { code, secret });
	return { finished, session: await exchanged.json() };
}

const GITHUB_ENV = { GITHUB_CLIENT_SECRET: "shh" };

const challengeOf = (secret) =>
	createHash("sha256").update(secret).digest("base64url");

test("an emailed link signs in only the app that asked for it", async () => {
	const { call, post, lastMail, confirm } = setup();
	const secret = "s".repeat(43);
	const requested = await post("/auth/magic-link", {
		email: "User@Example.com",
		locale: "zh-CN",
		challenge: challengeOf(secret),
	});
	assert.equal(requested.status, 200);
	const { link } = lastMail();
	assert.equal(link.searchParams.get("locale"), "zh-CN");

	for (let visit = 0; visit < 2; visit += 1) {
		const page = await call(`${link.pathname}${link.search}`);
		assert.equal(page.status, 200);
		assert.equal(page.headers.get("cache-control"), "no-store");
		const html = await page.text();
		assert.match(html, /<form method="post"/);
		assert.match(html, /验证码/);
	}

	const redirect = await confirm(link);
	assert.equal(redirect.status, 303);
	const deepLink = new URL(redirect.headers.get("location"));
	assert.equal(deepLink.protocol, "risuko:");
	assert.equal(deepLink.searchParams.get("token"), null);
	const code = deepLink.searchParams.get("code");

	const stolen = await post("/auth/exchange", { code, secret: "x".repeat(43) });
	assert.equal(stolen.status, 400);

	const exchanged = await post("/auth/exchange", { code, secret });
	assert.equal(exchanged.status, 200);
	const session = await exchanged.json();
	assert.equal(session.user.email, "user@example.com");
	const me = await call("/auth/me", {
		headers: { Authorization: `Bearer ${session.token}`, ...CLIENT },
	});
	assert.equal(me.status, 200);

	assert.equal((await post("/auth/exchange", { code, secret })).status, 400);
	assert.equal((await confirm(link)).status, 400);
	assert.equal((await call(`${link.pathname}${link.search}`)).status, 400);
});

test("apps without the sign-in handoff are told to update", async () => {
	const { mail, call, post } = setup();
	const requested = await post("/auth/magic-link", {
		email: "old@example.com",
	});
	assert.equal(requested.status, 403);
	assert.match((await requested.json()).error, /update Risuko/i);
	assert.equal(mail.length, 0);

	const verified = await post("/auth/verify-otp", {
		email: "old@example.com",
		code: "123456",
	});
	assert.equal(verified.status, 403);

	const github = await call("/auth/github");
	assert.equal(github.status, 400);
	assert.equal(github.headers.get("location"), null);
	assert.match(await github.text(), /Update Risuko to sign in/);
});

test("a session only works from an app that identifies itself", async () => {
	const { call, signIn, authed } = setup();
	const { token } = await signIn("user@example.com");
	const bare = { headers: { Authorization: `Bearer ${token}` } };

	for (const path of ["/auth/me", "/settings", "/share/code/ABCD1234"]) {
		const refused = await call(path, bare);
		assert.equal(refused.status, 403, path);
		assert.match((await refused.json()).error, /update Risuko/i);
	}
	const stale = await call("/auth/me", {
		headers: { ...bare.headers, "X-Risuko-Client": "1" },
	});
	assert.equal(stale.status, 403);
	const shareJson = await call("/share/ABCD1234?format=json", bare);
	assert.equal(shareJson.status, 403);

	assert.equal((await authed("/auth/me", token)).status, 200);
	assert.equal((await authed("/auth/me", "f".repeat(64))).status, 401);

	const loggedOut = await call("/auth/logout", { method: "POST", ...bare });
	assert.equal(loggedOut.status, 200);
	assert.equal((await authed("/auth/me", token)).status, 401);
});

test("a settings push based on an older revision is refused with the newer copy", async () => {
	const { signIn, authed } = setup();
	const { token } = await signIn("user@example.com");
	const put = (data, baseRev) =>
		authed("/settings", token, {
			method: "PUT",
			body: JSON.stringify({ category: "stats", data, baseRev }),
		});
	const first = { version: 1, monthly: { a: 1 } };
	const second = { version: 1, monthly: { a: 1, b: 2 } };

	assert.equal((await put(first)).status, 400);
	const created = await (await put(first, 0)).json();
	assert.equal(created.success, true);

	const stale = await put(second, 0);
	assert.equal(stale.status, 409);
	assert.deepEqual(await stale.json(), {
		error: "Settings were changed on another device",
		rev: created.rev,
		updatedAt: created.updatedAt,
		data: first,
	});

	const updated = await (await put(second, created.rev)).json();
	assert.equal(updated.rev, created.rev + 1);
	assert.equal((await put(first, created.rev)).status, 409);

	const all = await (await authed("/settings", token)).json();
	assert.deepEqual(all.settings, { stats: second });
	assert.deepEqual(all.revs, { stats: updated.rev });
	const one = await (await authed("/settings/stats", token)).json();
	assert.equal(one.rev, updated.rev);
});

test("statistics up to the storage limit are accepted and larger ones refused", async () => {
	const { signIn, authed } = setup();
	const { token } = await signIn("user@example.com");
	const put = (bytes) =>
		authed("/settings", token, {
			method: "PUT",
			body: JSON.stringify({
				category: "stats",
				data: { version: 1, monthly: { blob: "x".repeat(bytes) } },
				baseRev: 0,
			}),
		});
	assert.equal((await put(1_500_000)).status, 200);
	assert.equal((await put(1_950_000)).status, 413);
});

test("the service-wide email budget can be set per deployment", async () => {
	const { env, ask } = setup({ LOGIN_EMAILS_SERVICE_PER_HOUR: "2" });
	env.DB.sqlite
		.prepare(
			"INSERT INTO users (id, email) VALUES ('u1', 'member@example.com')",
		)
		.run();
	assert.equal((await ask("new1@example.com")).status, 200);
	assert.equal((await ask("new2@example.com")).status, 200);
	assert.equal((await ask("new3@example.com")).status, 429);
	assert.equal((await ask("member@example.com")).status, 200);
});

test("pressing the link on another device leaves the code working", async () => {
	const { post, lastMail, confirm } = setup();
	const secret = "s".repeat(43);
	await post("/auth/magic-link", {
		email: "user@example.com",
		challenge: challengeOf(secret),
	});
	const { link, code } = lastMail();
	const elsewhere = await confirm(link);
	assert.equal(elsewhere.status, 303);
	const stranded = new URL(elsewhere.headers.get("location")).searchParams.get(
		"code",
	);
	const verified = await post(
		"/auth/verify-otp",
		{
			email: "user@example.com",
			code,
			secret,
		},
		undefined,
		CLIENT,
	);
	assert.equal(verified.status, 200);
	assert.equal(
		(await post("/auth/exchange", { code: stranded, secret })).status,
		400,
	);
	assert.equal((await confirm(link)).status, 400);
	assert.equal(
		(
			await post(
				"/auth/verify-otp",
				{
					email: "user@example.com",
					code,
					secret,
				},
				undefined,
				CLIENT,
			)
		).status,
		400,
	);
});

test("a link pressed on another device can be pressed again on the right one", async () => {
	const { post, lastMail, confirm } = setup();
	const secret = "s".repeat(43);
	await post("/auth/magic-link", {
		email: "user@example.com",
		challenge: challengeOf(secret),
	});
	const { link, code } = lastMail();
	const handoffOf = async () =>
		new URL((await confirm(link)).headers.get("location")).searchParams.get(
			"code",
		);
	const stranded = await handoffOf();
	const mine = await handoffOf();
	assert.equal(
		(await post("/auth/exchange", { code: mine, secret })).status,
		200,
	);
	assert.equal(
		(await post("/auth/exchange", { code: stranded, secret })).status,
		400,
	);
	assert.equal(
		(
			await post(
				"/auth/verify-otp",
				{
					email: "user@example.com",
					code,
					secret,
				},
				undefined,
				CLIENT,
			)
		).status,
		400,
	);
});

test("opening the emailed link does not use up the typed code", async () => {
	const { call, ask, verify, lastMail } = setup();
	await ask("user@example.com");
	const { link, code } = lastMail();
	await call(`${link.pathname}${link.search}`);
	const verified = await verify("user@example.com", code);
	assert.equal(verified.status, 200);
	assert.ok((await verified.json()).token);
});

test("the typed code stops working after five wrong guesses", async () => {
	const { ask, verify, lastMail } = setup();
	await ask("user@example.com");
	const { code } = lastMail();
	const wrong = code === "000000" ? "111111" : "000000";
	for (let i = 0; i < 5; i += 1) {
		assert.equal((await verify("user@example.com", wrong)).status, 400);
	}
	assert.equal((await verify("user@example.com", code)).status, 400);
});

test("one address is stopped per requester before the address cap", async () => {
	const { ask } = setup();
	const statuses = [];
	for (let i = 0; i < 6; i += 1) {
		statuses.push((await ask("user@example.com", "1.1.1.1")).status);
	}
	assert.deepEqual(statuses, [200, 200, 200, 200, 200, 429]);
	assert.equal((await ask("user@example.com", "2.2.2.2")).status, 200);
});

test("a flooded address still gets a link that signs in", async () => {
	const { call, post, ask, lastMail, confirm } = setup();
	for (let i = 0; i < 8; i += 1) {
		await ask("user@example.com", `9.9.9.${i}`, OTHER_SECRET);
	}
	const secret = "s".repeat(43);
	const requested = await post(
		"/auth/magic-link",
		{ email: "user@example.com", challenge: challengeOf(secret) },
		"1.1.1.1",
	);
	assert.equal(requested.status, 200);
	assert.equal((await requested.json()).linkOnly, true);
	const { link, code } = lastMail();
	assert.equal(code, null);
	const page = await (await call(`${link.pathname}${link.search}`)).text();
	assert.match(page, /Open this email there</);
	assert.doesNotMatch(page, /type the code/);
	const redirect = await confirm(link);
	assert.equal(redirect.status, 303);
	assert.equal(redirect.headers.get("cache-control"), "no-store");
	const handoff = new URL(redirect.headers.get("location")).searchParams.get(
		"code",
	);
	const exchanged = await post("/auth/exchange", { code: handoff, secret });
	assert.equal(exchanged.status, 200);
});

test("a typed code only works for the app that requested it", async () => {
	const { post, ask, lastMail } = setup();
	const secret = "s".repeat(43);
	const requested = await post("/auth/magic-link", {
		email: "user@example.com",
		challenge: challengeOf(secret),
	});
	assert.equal((await requested.json()).linkOnly, false);
	const { code } = lastMail();
	await ask("user@example.com", "6.6.6.6", OTHER_SECRET);
	const body = { email: "user@example.com", code };
	assert.equal((await post("/auth/verify-otp", body)).status, 403);
	assert.equal(
		(
			await post(
				"/auth/verify-otp",
				{ ...body, secret: OTHER_SECRET },
				undefined,
				CLIENT,
			)
		).status,
		400,
	);
	assert.equal(
		(await post("/auth/verify-otp", { ...body, secret }, undefined, CLIENT))
			.status,
		200,
	);
});

test("a failed email does not use up a slot", async () => {
	const { env, ask } = setup({
		EMAIL: {
			async send() {
				throw new Error("mail down");
			},
		},
	});
	const res = await ask("user@example.com");
	assert.equal(res.status, 500);
	const { rows } = env.DB.sqlite
		.prepare("SELECT COUNT(*) AS rows FROM magic_link_tokens")
		.get();
	assert.equal(rows, 0);
});

test("cooldowns are kept per address and requester", async (t) => {
	const seen = new Set();
	const limited = new Set();
	globalThis.caches = {
		default: {
			async match(request) {
				return seen.has(request.url) ? new Response("1") : undefined;
			},
			async put(request) {
				seen.add(request.url);
			},
		},
	};
	t.after(() => {
		delete globalThis.caches;
	});
	const limiter = {
		async limit({ key }) {
			return { success: !limited.has(key) };
		},
	};
	const { ask } = setup({
		DISABLE_RATE_LIMIT: undefined,
		RATE_LIMITER: limiter,
		OTP_LIMITER: limiter,
		VERIFY_LIMITER: limiter,
	});
	assert.equal((await ask("user@example.com", "1.1.1.1")).status, 200);
	assert.equal((await ask("user@example.com", "1.1.1.1")).status, 429);
	assert.equal((await ask("user@example.com", "2.2.2.2")).status, 200);
	assert.equal((await ask("else@example.com", "1.1.1.1")).status, 200);
	assert.equal(
		(await ask("v6@example.com", "2001:db8:0:1:aaaa::1")).status,
		200,
	);
	assert.equal(
		(await ask("v6@example.com", "2001:db8:0:1:bbbb::2")).status,
		429,
	);
	limited.add("user@example.com|3.3.3.3");
	assert.equal((await ask("user@example.com", "3.3.3.3")).status, 429);
});

test("sign-in requests from other websites are refused", async () => {
	const { postFrom } = setup();
	const ask = (origin) =>
		postFrom(origin, "/auth/magic-link", {
			email: "user@example.com",
			challenge: challengeOf(SECRET),
		});
	assert.equal((await ask("https://evil.example")).status, 403);
	assert.equal((await ask("null")).status, 403);
	assert.equal((await ask("tauri://localhost")).status, 200);
	assert.equal((await ask("http://tauri.localhost")).status, 200);
	assert.equal((await ask("http://localhost:1420")).status, 200);
	assert.equal((await ask(ORIGIN)).status, 200);
	const verify = await postFrom("https://evil.example", "/auth/verify-otp", {
		email: "user@example.com",
		code: "123456",
	});
	assert.equal(verify.status, 403);
});

test("the email is sent to the same address the account uses", async () => {
	const { mail, ask, verify } = setup();
	const res = await ask("Ja\u212Ae@Example.com");
	assert.equal(res.status, 200);
	assert.equal(mail.at(-1).to, "jake@example.com");
	assert.equal((await ask("a\ud800@example.com")).status, 400);
	assert.equal((await verify("a\ud800@example.com", "123456")).status, 400);
});

test("malformed bodies are rejected without a server error", async () => {
	const { post } = setup();
	assert.equal((await post("/auth/magic-link", "{")).status, 400);
	assert.equal((await post("/auth/magic-link", "null")).status, 400);
	assert.equal(
		(await post("/auth/verify-otp", { email: 1, code: 2 }, undefined, CLIENT))
			.status,
		400,
	);
	assert.equal(
		(await post("/auth/exchange", { code: "x", secret: "y" })).status,
		400,
	);
	assert.equal((await post("/auth/exchange", "[]")).status, 400);
});

test("github sign-in ties the oauth state to the browser that started it", async () => {
	const { call } = setup(GITHUB_ENV);
	const challenge = challengeOf("secret");
	const started = await call(`/auth/github?challenge=${challenge}`);
	assert.equal(started.status, 302);
	const state = new URL(started.headers.get("location")).searchParams.get(
		"state",
	);
	const [nonce, carried] = state.split(".");
	assert.equal(carried, challenge);
	const cookie = started.headers.get("set-cookie");
	assert.match(cookie, new RegExp(`^__Host-risuko_oauth=${nonce};`));
	assert.match(cookie, /HttpOnly/);
	assert.match(cookie, /SameSite=Lax/);
	assert.match(cookie, /Secure/);
	assert.equal(
		(await call("/auth/github?challenge=not-a-challenge")).status,
		400,
	);
});

test("a github callback from another browser is refused before any lookup", async (t) => {
	const requested = stubGithub(t, {});
	const { call } = setup(GITHUB_ENV);
	const started = await call(`/auth/github?challenge=${challengeOf(SECRET)}`);
	const state = new URL(started.headers.get("location")).searchParams.get(
		"state",
	);
	const bare = await call(`/auth/github/callback?code=abc&state=${state}`);
	assert.equal(bare.status, 400);
	const wrong = await call(`/auth/github/callback?code=abc&state=${state}`, {
		headers: { Cookie: `__Host-risuko_oauth=${"0".repeat(64)}` },
	});
	assert.equal(wrong.status, 400);
	assert.equal(wrong.headers.get("set-cookie"), null);
	assert.match(await wrong.text(), /Sign-in could not be completed/);
	assert.equal(
		(await call("/auth/github/callback?error=access_denied")).status,
		400,
	);
	assert.deepEqual(requested, []);
});

test("github sign-in finds an account under a verified secondary email", async (t) => {
	stubGithub(t, {
		emails: [
			{ email: "primary@example.com", primary: true, verified: true },
			{ email: "ja\u212Ae@example.com", primary: false, verified: true },
			{ email: "second@example.com", primary: false, verified: true },
		],
	});
	const { env, call, post } = setup(GITHUB_ENV);
	env.DB.sqlite
		.prepare(
			"INSERT INTO users (id, email) VALUES ('u1', 'second@example.com'), ('u2', 'jake@example.com')",
		)
		.run();
	const { session } = await githubSignIn(call, post);
	assert.equal(session.user.id, "u1");
});

test("github sign-in joins the account that owns the verified email", async (t) => {
	stubGithub(t, {
		emails: [
			{ email: "spoof@example.com", primary: true, verified: false },
			{ email: "Owner@Example.com", primary: false, verified: true },
		],
	});
	const { call, post, signIn } = setup(GITHUB_ENV);
	const byEmail = await signIn("owner@example.com");
	const { finished, session } = await githubSignIn(call, post);
	assert.equal(finished.headers.get("cache-control"), "no-store");
	assert.match(finished.headers.get("set-cookie"), /Max-Age=0/);
	assert.equal(session.user.id, byEmail.user.id);
	assert.equal(session.user.githubUsername, "octo");
	const again = await githubSignIn(call, post);
	assert.equal(again.session.user.id, byEmail.user.id);
});

test("github sign-in refuses to sign a different github account into an already-linked user", async (t) => {
	stubGithub(t, {
		id: 8,
		login: "second",
		emails: [{ email: "owner@example.com", primary: true, verified: true }],
	});
	const { env, call, post } = setup(GITHUB_ENV);
	env.DB.sqlite
		.prepare(
			"INSERT INTO users (id, email, github_id, github_username) VALUES ('u1', 'owner@example.com', 7, 'first')",
		)
		.run();
	const { finished, session } = await githubSignIn(call, post);
	assert.equal(finished.status, 409);
	assert.equal(session, null);
	assert.match(await finished.text(), /Sign-in could not be completed/);
	const row = env.DB.sqlite
		.prepare("SELECT github_id, github_username FROM users WHERE id = 'u1'")
		.get();
	assert.deepEqual({ ...row }, { github_id: 7, github_username: "first" });
	const { handoffs } = env.DB.sqlite
		.prepare("SELECT COUNT(*) AS handoffs FROM auth_handoffs")
		.get();
	assert.equal(handoffs, 0);
});

test("a failed github email lookup does not create a second account", async (t) => {
	stubGithub(t, { emailsStatus: 500 });
	const { env, call, post } = setup(GITHUB_ENV);
	const { finished } = await githubSignIn(call, post);
	assert.equal(finished.status, 502);
	const { users } = env.DB.sqlite
		.prepare("SELECT COUNT(*) AS users FROM users")
		.get();
	assert.equal(users, 0);
});

test("a github-only account picks up its verified email when it is free", async (t) => {
	const { env, call, post } = setup(GITHUB_ENV);
	env.DB.sqlite
		.prepare(
			"INSERT INTO users (id, github_id, github_username) VALUES ('u1', 7, 'octo')",
		)
		.run();
	stubGithub(t, { emailsStatus: 500 });
	assert.equal((await githubSignIn(call, post)).session.user.id, "u1");
	t.mock.restoreAll();
	stubGithub(t, {
		emails: [{ email: "owner@example.com", primary: true, verified: true }],
	});
	const { session } = await githubSignIn(call, post);
	assert.equal(session.user.id, "u1");
	assert.equal(session.user.email, "owner@example.com");
});

test("a github-only account keeps signing in when its email belongs to another account", async (t) => {
	stubGithub(t, {
		emails: [{ email: "owner@example.com", primary: true, verified: true }],
	});
	const { env, call, post } = setup(GITHUB_ENV);
	env.DB.sqlite
		.prepare(
			"INSERT INTO users (id, email, github_id, github_username) VALUES ('u1', NULL, 7, 'octo'), ('u2', 'owner@example.com', NULL, NULL)",
		)
		.run();
	const { session } = await githubSignIn(call, post);
	assert.equal(session.user.id, "u1");
	assert.equal(session.user.email, null);
});

test("verify-otp returns 400 expired session for v2 client with null secret and 403 for old client", async () => {
	const { post } = setup();
	const oldClient = await post("/auth/verify-otp", {
		email: "user@example.com",
		code: "123456",
		secret: SECRET,
	});
	assert.equal(oldClient.status, 403);
	assert.match((await oldClient.json()).error, /update Risuko/i);

	const stale = await post(
		"/auth/verify-otp",
		{
			email: "user@example.com",
			code: "123456",
			secret: null,
		},
		undefined,
		CLIENT,
	);
	assert.equal(stale.status, 400);
	assert.equal(stale.headers.get("cache-control"), "no-store");
	assert.equal(
		(await stale.json()).error,
		"Sign-in session expired or invalid. Please request a new code.",
	);
});

test("GET /config requires both EMAIL and EMAIL_FROM for email auth", async () => {
	const withoutFrom = setup({ EMAIL_FROM: "" });
	const res1 = await withoutFrom.call("/config");
	assert.equal((await res1.json()).authMethods.email, false);

	const configured = setup();
	const res2 = await configured.call("/config");
	assert.equal((await res2.json()).authMethods.email, true);
});

test("magic-link rejects control chars, oversized bodies, leaks no internal error, and clears cooldown on send failure", async (t) => {
	const seen = new Set();
	globalThis.caches = {
		default: {
			async match(request) {
				return seen.has(request.url) ? new Response("1") : undefined;
			},
			async put(request) {
				seen.add(request.url);
			},
			async delete(request) {
				return seen.delete(request.url);
			},
		},
	};
	t.after(() => {
		delete globalThis.caches;
	});
	const limiter = {
		async limit() {
			return { success: true };
		},
	};
	let failOnce = true;
	const { call, post, ask } = setup({
		DISABLE_RATE_LIMIT: undefined,
		RATE_LIMITER: limiter,
		OTP_LIMITER: limiter,
		VERIFY_LIMITER: limiter,
		EMAIL: {
			async send() {
				if (failOnce) {
					failOnce = false;
					throw new Error("internal-smtp-secret-detail");
				}
			},
		},
	});

	assert.equal((await ask("a\x00b@example.com")).status, 400);
	assert.equal((await ask("a\x7fb@example.com")).status, 400);
	assert.equal((await ask("<a@example.com>")).status, 400);

	const hugeAuth = await post("/auth/magic-link", "x".repeat(9000));
	assert.equal(hugeAuth.status, 413);

	const hugeForm = await call("/auth/magic-link/callback", {
		method: "POST",
		headers: { "Content-Type": "application/x-www-form-urlencoded" },
		body: `token=${"a".repeat(5000)}`,
	});
	assert.equal(hugeForm.status, 413);

	const failed = await ask("retry@example.com", "1.2.3.4");
	assert.equal(failed.status, 500);
	assert.equal(failed.headers.get("cache-control"), "no-store");
	const failedBody = await failed.json();
	assert.equal(failedBody.error, "Failed to send verification email");
	assert.doesNotMatch(failedBody.error, /internal-smtp-secret-detail/);

	const retried = await ask("retry@example.com", "1.2.3.4");
	assert.equal(retried.status, 200);
});

test("negative or invalid LOGIN_EMAILS_SERVICE_PER_HOUR does not disable service budget", async () => {
	const { ask } = setup({ LOGIN_EMAILS_SERVICE_PER_HOUR: "-1" });
	assert.equal((await ask("valid@example.com")).status, 200);
});

test("github oauth returns 503 when unconfigured, HTML on callback errors, refreshes username, and omits wildcard CORS on HTML/OAuth routes", async (t) => {
	const unconfigured = setup({ GITHUB_CLIENT_SECRET: "" });
	const start503 = await unconfigured.call(
		`/auth/github?challenge=${challengeOf(SECRET)}`,
	);
	assert.equal(start503.status, 503);
	assert.equal(start503.headers.get("access-control-allow-origin"), null);
	assert.match(
		start503.headers.get("content-security-policy"),
		/form-action 'self'/,
	);
	assert.match(await start503.text(), /Sign-in could not be completed/);

	const { env, call, post } = setup(GITHUB_ENV);
	env.DB.sqlite
		.prepare(
			"INSERT INTO users (id, email, github_id, github_username) VALUES ('u1', 'octo@example.com', 7, 'oldname')",
		)
		.run();
	stubGithub(t, { id: 7, login: "newname" });
	const { finished, session } = await githubSignIn(call, post);
	assert.equal(finished.status, 302);
	assert.equal(finished.headers.get("access-control-allow-origin"), null);
	assert.equal(session.user.githubUsername, "newname");

	t.mock.restoreAll();
	t.mock.method(globalThis, "fetch", async () => {
		return new Response("bad gateway", { status: 502 });
	});
	const started = await call(`/auth/github?challenge=${challengeOf(SECRET)}`);
	const state = new URL(started.headers.get("location")).searchParams.get(
		"state",
	);
	const cookie = started.headers.get("set-cookie").split(";")[0];
	const failedCb = await call(`/auth/github/callback?code=abc&state=${state}`, {
		headers: { Cookie: cookie, "Accept-Language": "zh-CN;q=0.9,en;q=0.8" },
	});
	assert.equal(failedCb.status, 502);
	assert.match(failedCb.headers.get("content-type"), /text\/html/);
	assert.match(await failedCb.text(), /无法完成登录/);

	const magicCb = await call("/auth/magic-link/callback?token=invalid");
	assert.equal(magicCb.headers.get("access-control-allow-origin"), null);
	assert.match(
		magicCb.headers.get("content-security-policy"),
		/form-action 'self'/,
	);
});

test("settings supports SHA-256 ETag, weak/list/wildcard If-None-Match, Cache-Control, Vary, and deleting retired credentials", async () => {
	const { env, signIn, authed, call } = setup();
	const { token, user } = await signIn("etag@example.com");

	const putRes = await authed("/settings", token, {
		method: "PUT",
		body: JSON.stringify({
			category: "appearance",
			data: { theme: "dark" },
			baseRev: 0,
		}),
	});
	assert.equal(putRes.status, 200);
	assert.equal(putRes.headers.get("cache-control"), "private, no-cache");
	assert.equal(putRes.headers.get("vary"), "Authorization");
	const { rev } = await putRes.json();

	const allRes = await authed("/settings", token);
	assert.equal(allRes.status, 200);
	assert.equal(allRes.headers.get("cache-control"), "private, no-cache");
	assert.equal(allRes.headers.get("vary"), "Authorization");
	const allEtag = allRes.headers.get("etag");
	assert.match(allEtag, /^"all-[0-9a-f]{32}"$/);

	for (const inm of [allEtag, `W/${allEtag}`, `"other", W/${allEtag}`, "*"]) {
		const res304 = await authed("/settings", token, {
			headers: { "If-None-Match": inm },
		});
		assert.equal(res304.status, 304, `GET /settings If-None-Match: ${inm}`);
		assert.equal(res304.headers.get("etag"), allEtag);
		assert.equal(res304.headers.get("cache-control"), "private, no-cache");
		assert.equal(res304.headers.get("vary"), "Authorization");
	}

	const catRes = await authed("/settings/appearance", token);
	assert.equal(catRes.status, 200);
	assert.equal(catRes.headers.get("cache-control"), "private, no-cache");
	assert.equal(catRes.headers.get("vary"), "Authorization");
	const catEtag = `"rev-${rev}"`;
	assert.equal(catRes.headers.get("etag"), catEtag);

	for (const inm of [catEtag, `W/${catEtag}`, `"rev-1", W/${catEtag}`, "*"]) {
		const res304 = await authed("/settings/appearance", token, {
			headers: { "If-None-Match": inm },
		});
		assert.equal(
			res304.status,
			304,
			`GET /settings/appearance If-None-Match: ${inm}`,
		);
		assert.equal(res304.headers.get("etag"), catEtag);
	}

	env.DB.sqlite
		.prepare(
			"INSERT INTO settings (user_id, category, data, updated_at, rev) VALUES (?, 'credentials', '{}', 1, 1)",
		)
		.run(user.id);
	const writeCred = await authed("/settings", token, {
		method: "PUT",
		body: JSON.stringify({
			category: "credentials",
			data: { "saved-credentials": [] },
			baseRev: 1,
		}),
	});
	assert.equal(writeCred.status, 400);
	const delCred = await authed("/settings/credentials", token, {
		method: "DELETE",
	});
	assert.equal(delCred.status, 200);
	const remaining = env.DB.sqlite
		.prepare(
			"SELECT COUNT(*) AS n FROM settings WHERE user_id = ? AND category = 'credentials'",
		)
		.get(user.id).n;
	assert.equal(remaining, 0);

	const hugeToken = await call("/settings", {
		headers: { Authorization: `Bearer ${"a".repeat(200)}`, ...CLIENT },
	});
	assert.equal(hugeToken.status, 401);
});

test("share endpoints enforce ticket and body limits, sanitize file sizes, enforce owner-only revoke, and harden HTML responses", async () => {
	const { env, signIn, authed, call } = setup();
	const owner = await signIn("owner@example.com");
	const peer = await signIn("peer@example.com");

	const oversizedTicket = await authed("/share", owner.token, {
		method: "POST",
		body: JSON.stringify({ ticket: "t".repeat(8193) }),
	});
	assert.equal(oversizedTicket.status, 400);

	const oversizedBody = await authed("/share", owner.token, {
		method: "POST",
		body: JSON.stringify({ ticket: "ok", pad: "x".repeat(270_000) }),
	});
	assert.equal(oversizedBody.status, 413);

	const createdRes = await authed("/share", owner.token, {
		method: "POST",
		body: JSON.stringify({
			ticket: "iroh-ticket-1",
			files: [
				{ name: "good.bin", size: 4096 },
				{ name: "neg.bin", size: -5 },
				{ name: "float.bin", size: 12.5 },
				{ name: "unsafe.bin", size: Number.MAX_SAFE_INTEGER + 2 },
			],
		}),
	});
	assert.equal(createdRes.status, 200);
	assert.equal(createdRes.headers.get("cache-control"), "no-store");
	const created = await createdRes.json();
	assert.deepEqual(created.files, [
		{ name: "good.bin", size: 4096 },
		{ name: "neg.bin", size: 0 },
		{ name: "float.bin", size: 0 },
		{ name: "unsafe.bin", size: 0 },
	]);

	const htmlRes = await call(`/share/${created.deviceCode}`, {
		headers: {
			Accept: "text/html, application/xhtml+xml, application/json;q=0.5",
			"Accept-Language": "zh-CN;q=0.9,en;q=0.8",
		},
	});
	assert.equal(htmlRes.status, 200);
	assert.equal(htmlRes.headers.get("cache-control"), "no-store");
	assert.equal(htmlRes.headers.get("referrer-policy"), "no-referrer");
	assert.equal(htmlRes.headers.get("x-content-type-options"), "nosniff");
	assert.equal(htmlRes.headers.get("access-control-allow-origin"), null);
	const expectedHash = createHash("sha256")
		.update(SHARE_COPY_SCRIPT, "utf8")
		.digest("base64");
	const csp = htmlRes.headers.get("content-security-policy");
	assert.match(csp, /frame-ancestors 'none'/);
	assert.ok(csp.includes(`'sha256-${expectedHash}'`));
	const html = await htmlRes.text();
	assert.match(html, /有人想向你发送文件/);
	assert.ok(!html.includes(`var code = "${created.deviceCode}"`));

	const badLocaleRes = await call(
		`/share/${created.deviceCode}?locale=${"x".repeat(40)}`,
	);
	assert.equal(badLocaleRes.status, 200);
	assert.match(await badLocaleRes.text(), /<html lang="en">/);

	const jsonPrefRes = await call(`/share/${created.deviceCode}`, {
		headers: { Accept: "application/json, text/html;q=0.5", ...CLIENT },
	});
	assert.equal(jsonPrefRes.status, 401);

	const missingHtml = await call("/share/AAAAAAAA");
	assert.equal(missingHtml.status, 404);
	assert.equal(missingHtml.headers.get("cache-control"), "no-store");
	assert.equal(missingHtml.headers.get("referrer-policy"), "no-referrer");
	assert.equal(missingHtml.headers.get("x-content-type-options"), "nosniff");
	assert.match(
		missingHtml.headers.get("content-security-policy"),
		/frame-ancestors 'none'/,
	);

	assert.equal(
		(
			await authed(`/share/${created.deviceCode}`, peer.token, {
				method: "DELETE",
			})
		).status,
		403,
	);
	assert.equal(
		(
			await authed(`/share/${created.shareId}`, peer.token, {
				method: "DELETE",
			})
		).status,
		403,
	);

	env.DB.sqlite
		.prepare(
			"INSERT INTO share_sessions (id, device_code, direction, ticket, user_id, expires_at, created_at) VALUES ('null-share', 'ABCD2345', 'send', 't', NULL, ?, 1)",
		)
		.run(Math.floor(Date.now() / 1000) + 3600);
	assert.equal(
		(await authed("/share/ABCD2345", owner.token, { method: "DELETE" })).status,
		403,
	);

	assert.equal(
		(
			await authed(`/share/${created.deviceCode}`, owner.token, {
				method: "DELETE",
			})
		).status,
		200,
	);
	assert.equal((await call(`/share/${created.deviceCode}`)).status, 404);

	const created2 = await (
		await authed("/share", owner.token, {
			method: "POST",
			body: JSON.stringify({ ticket: "iroh-ticket-2" }),
		})
	).json();
	assert.equal(
		(
			await authed(`/share/${created2.shareId}`, owner.token, {
				method: "DELETE",
			})
		).status,
		200,
	);
	assert.equal((await call(`/share/${created2.deviceCode}`)).status, 404);
});

test("unhandled errors return structured 500 JSON without leaking details", async () => {
	const brokenDb = {
		prepare() {
			throw new Error("sensitive-db-details");
		},
	};
	const { call } = setup({ DB: brokenDb });
	const res = await call("/auth/me", {
		headers: { Authorization: "Bearer tok", ...CLIENT },
	});
	assert.equal(res.status, 500);
	const body = await res.json();
	assert.deepEqual(body, { error: "Internal server error" });
});
