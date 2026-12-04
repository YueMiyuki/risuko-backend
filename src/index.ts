import { Hono } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { cors } from "hono/cors";
import {
	AUTH_PAGE_HEADERS,
	buildMagicLinkConfirmPage,
	buildMagicLinkExpiredPage,
	buildSignInFailedPage,
	buildUpdateRequiredPage,
} from "./authPage";
import { checkCooldown } from "./cache";
import {
	cleanupExpired,
	consumeLoginCodeAndSignIn,
	createAuthHandoff,
	createMagicLinkHandoff,
	createMagicLinkToken,
	createShareSession,
	createUser,
	deleteSettingsBySession,
	exchangeAuthHandoff,
	generateOTP,
	generateToken,
	getSettingCategoryBySession,
	getSettings,
	getSettingsBySession,
	getSessionUserId,
	getShareSessionById,
	getUserByEmail,
	getUserByGithubId,
	getUsersByEmails,
	linkGithubAndCreateHandoff,
	liveMagicLink,
	logoutSession,
	releaseMagicLinkToken,
	resolveShareBySession,
	revokeShareBySession,
	type ShareSessionRow,
	sameText,
	setUserEmailAndCreateHandoff,
	type UserRow,
	writeSettingsBySession,
} from "./db";
import { buildMagicLinkEmail } from "./email";
import {
	buildGithubAuthURL,
	exchangeGithubCode,
	getGithubUser,
	getGithubVerifiedEmails,
} from "./github";
import { ipRateKey } from "./ip";
import {
	type AppContext,
	authMiddleware,
	bearerToken,
	fromCurrentClient,
	UPDATE_REQUIRED,
} from "./middleware";
import { STATS_PART_BYTES, validateSettingsWrite } from "./settingsSchema";
import { buildShareLandingPage, type ShareFileMeta } from "./share";
export interface Env {
	DB: D1Database;
	EMAIL: SendEmail;
	EMAIL_FROM: string;
	GITHUB_CLIENT_ID: string;
	GITHUB_CLIENT_SECRET: string;
	APP_DEEP_LINK_SCHEME: string;
	DISABLE_RATE_LIMIT?: string;
	LOGIN_EMAILS_SERVICE_PER_HOUR?: string;
	RATE_LIMITER: RateLimit;
	OTP_LIMITER: RateLimit;
	VERIFY_LIMITER: RateLimit;
}

export interface Vars {
	userId: string;
	user: UserRow;
	sessionToken: string;
	clientIp?: string;
}

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

const app = new Hono<{ Bindings: Env; Variables: Vars }>();

app.use("*", cors());

const SLOW_DOWN = "Too many requests. Please slow down.";
const RATE_LIMITED = "Rate limit exceeded. Please slow down.";
const TRY_LATER = "Too many requests. Please try again later.";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const OTP_RE = /^\d{6}$/;
const HEX_TOKEN_RE = /^[0-9a-f]{64}$/;
const CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;
const OAUTH_STATE_RE = /^([0-9a-f]{64})\.([A-Za-z0-9_-]{43})$/;
const OAUTH_COOKIE = "risuko_oauth";
const OAUTH_COOKIE_SECONDS = 10 * 60;
const MAX_EMAIL_LENGTH = 254;
const MAX_LOGIN_SECRET_LENGTH = 256;
const UNKNOWN_IP = "unknown";
const APP_WEB_HOSTS = new Set([
	"localhost",
	"tauri.localhost",
	"127.0.0.1",
	"[::1]",
]);

function loginEmail(value: unknown): string | null {
	return typeof value === "string" &&
		value.length <= MAX_EMAIL_LENGTH &&
		EMAIL_RE.test(value) &&
		!/\p{Cs}/u.test(value)
		? value.toLowerCase()
		: null;
}

function fromForeignWebPage(c: AppContext): boolean {
	const origin = c.req.header("Origin");
	if (!origin) {
		return false;
	}
	let parsed: URL;
	try {
		parsed = new URL(origin);
	} catch {
		return true;
	}
	if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
		return false;
	}
	return (
		!APP_WEB_HOSTS.has(parsed.hostname) &&
		parsed.origin !== new URL(c.req.url).origin
	);
}

function clientIp(c: AppContext): string {
	const cached = c.get("clientIp");
	if (cached !== undefined) {
		return cached;
	}
	const ip = c.req.header("CF-Connecting-IP");
	const key = ip ? ipRateKey(ip) : UNKNOWN_IP;
	c.set("clientIp", key);
	return key;
}

function getWaitUntil(
	c: AppContext,
): ((promise: Promise<unknown>) => void) | undefined {
	try {
		const ctx = c.executionCtx;
		return (promise) => ctx.waitUntil(promise);
	} catch {
		return undefined;
	}
}

async function throttle(
	c: AppContext,
	opts: {
		limiter: RateLimit;
		key: string;
		cooldownKey?: string;
		cooldownSeconds?: number;
		cooldownMessage?: string;
		limitMessage: string;
	},
): Promise<Response | null> {
	if (c.env.DISABLE_RATE_LIMIT) {
		return null;
	}
	if (
		opts.cooldownSeconds &&
		(await checkCooldown(
			opts.cooldownKey ?? opts.key,
			opts.cooldownSeconds,
			getWaitUntil(c),
		))
	) {
		return c.json({ error: opts.cooldownMessage ?? opts.limitMessage }, 429);
	}
	const { success } = await opts.limiter.limit({ key: opts.key });
	if (!success) {
		return c.json({ error: opts.limitMessage }, 429);
	}
	return null;
}

async function readJsonObject(
	c: AppContext,
): Promise<Record<string, unknown> | null> {
	try {
		const body: unknown = await c.req.json();
		return body && typeof body === "object" && !Array.isArray(body)
			? (body as Record<string, unknown>)
			: null;
	} catch {
		return null;
	}
}

function deepLinkScheme(env: Env): string {
	return env.APP_DEEP_LINK_SCHEME || "risuko";
}

async function sha256Url(text: string): Promise<string> {
	const digest = new Uint8Array(
		await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(text)),
	);
	let binary = "";
	for (const byte of digest) {
		binary += String.fromCharCode(byte);
	}
	return btoa(binary)
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/, "");
}

function validChallenge(value: unknown): string | null {
	return typeof value === "string" && CHALLENGE_RE.test(value) ? value : null;
}

function loginSecret(value: unknown): string | null {
	return typeof value === "string" &&
		value.length > 0 &&
		value.length <= MAX_LOGIN_SECRET_LENGTH
		? value
		: null;
}

function oauthCookieOptions(c: AppContext) {
	const secure = new URL(c.req.url).protocol === "https:";
	return {
		path: "/",
		secure,
		httpOnly: true,
		sameSite: "Lax",
		prefix: secure ? "host" : undefined,
	} as const;
}

function signInFailedPage(c: AppContext, status: 400 | 502): Response {
	const locale = c.req.header("Accept-Language")?.split(",")[0]?.trim();
	return c.html(buildSignInFailedPage(locale), status, AUTH_PAGE_HEADERS);
}

function updateRequiredPage(c: AppContext): Response {
	const locale = c.req.header("Accept-Language")?.split(",")[0]?.trim();
	return c.html(buildUpdateRequiredPage(locale), 400, AUTH_PAGE_HEADERS);
}

function openApp(c: AppContext, handoff: string, status: 302 | 303): Response {
	c.header("Cache-Control", "no-store");
	c.header("Referrer-Policy", "no-referrer");
	return c.redirect(`${deepLinkScheme(c.env)}://auth?code=${handoff}`, status);
}

function authPage(c: AppContext, html: string, status: 200 | 400): Response {
	return c.html(html, status, AUTH_PAGE_HEADERS);
}

function userToJson(user: UserRow) {
	return {
		id: user.id,
		email: user.email,
		githubUsername: user.github_username,
	};
}

app.use("*", async (c, next) => {
	const limited = await throttle(c, {
		limiter: c.env.RATE_LIMITER,
		key: clientIp(c),
		limitMessage: RATE_LIMITED,
	});
	if (limited) {
		return limited;
	}
	await next();
});

app.get("/", (c) => c.json({ status: "ok" }));

app.get("/config", (c) => {
	const githubEnabled = !!(
		c.env.GITHUB_CLIENT_ID && c.env.GITHUB_CLIENT_SECRET
	);
	const emailEnabled = !!c.env.EMAIL;
	c.header("Cache-Control", "public, max-age=300");
	return c.json({
		authMethods: {
			email: emailEnabled,
			github: githubEnabled,
		},
		deepLinkScheme: deepLinkScheme(c.env),
		loginHandoff: true,
	});
});

for (const path of ["/auth/magic-link", "/auth/verify-otp", "/auth/exchange"]) {
	app.post(path, async (c, next) => {
		if (fromForeignWebPage(c)) {
			return c.json({ error: "Sign-in must be started from Risuko" }, 403);
		}
		await next();
	});
}

app.post("/auth/magic-link", async (c) => {
	const body = await readJsonObject(c);
	const locale = typeof body?.locale === "string" ? body.locale : undefined;
	const normalizedEmail = loginEmail(body?.email);
	if (!normalizedEmail) {
		return c.json({ error: "Valid email is required" }, 400);
	}
	const challenge = validChallenge(body?.challenge);
	if (!challenge) {
		return body?.challenge == null
			? c.json({ error: UPDATE_REQUIRED }, 403)
			: c.json({ error: "Invalid login request" }, 400);
	}

	const ip = clientIp(c);
	const requester = `${normalizedEmail}|${ip}`;

	const limited = await throttle(c, {
		limiter: c.env.OTP_LIMITER,
		key: requester,
		cooldownKey: `otp:${requester}`,
		cooldownSeconds: 30,
		cooldownMessage: "Please wait 30 seconds before requesting another code.",
		limitMessage: TRY_LATER,
	});
	if (limited) {
		return limited;
	}

	const code = generateOTP();
	const expiresAt = Math.floor(Date.now() / 1000) + 10 * 60;
	const issued = await createMagicLinkToken(c.env.DB, {
		email: normalizedEmail,
		code,
		expiresAt,
		challenge,
		requester: ip === UNKNOWN_IP ? null : await sha256Url(`ip:${ip}`),
		serviceBudget: Number(c.env.LOGIN_EMAILS_SERVICE_PER_HOUR) || undefined,
	});
	if (!issued) {
		return c.json(
			{
				error: "Too many login emails were requested. Please try again later.",
			},
			429,
		);
	}

	const magicLink = new URL("/auth/magic-link/callback", c.req.url);
	magicLink.searchParams.set("token", issued.magicToken);
	if (locale && locale.length <= 16) {
		magicLink.searchParams.set("locale", locale);
	}

	const { subject, html, text } = buildMagicLinkEmail(
		issued.code,
		magicLink.toString(),
		locale,
	);
	try {
		await c.env.EMAIL.send({
			to: normalizedEmail,
			from: { email: c.env.EMAIL_FROM, name: "Risuko Sync" },
			subject,
			html,
			text,
		});
	} catch (err) {
		const message = err instanceof Error ? err.message : "Unknown email error";
		console.error("[Risuko] magic-link email failed:", message);
		await releaseMagicLinkToken(c.env.DB, issued.id).catch(() => {});
		return c.json(
			{
				error: `Failed to send verification email: ${message}`,
			},
			500,
		);
	}

	return c.json({ success: true, linkOnly: !issued.code });
});

app.post("/auth/verify-otp", async (c) => {
	const body = await readJsonObject(c);
	const email = body?.email;
	const code = body?.code;
	if (
		typeof email !== "string" ||
		typeof code !== "string" ||
		!email ||
		!code
	) {
		return c.json({ error: "Email and code are required" }, 400);
	}
	const secret = loginSecret(body?.secret);
	if (!secret) {
		return c.json({ error: UPDATE_REQUIRED }, 403);
	}
	const normalizedEmail = loginEmail(email);
	if (!normalizedEmail || !OTP_RE.test(code)) {
		return c.json({ error: "Invalid or expired verification code" }, 400);
	}

	const requester = `${normalizedEmail}|${clientIp(c)}`;

	const limited = await throttle(c, {
		limiter: c.env.VERIFY_LIMITER,
		key: requester,
		cooldownKey: `verify:${requester}`,
		cooldownSeconds: 10,
		cooldownMessage: "Too many attempts. Please wait a few seconds.",
		limitMessage: "Too many verification attempts. Please try again later.",
	});
	if (limited) {
		return limited;
	}

	const challenge = await sha256Url(secret);
	const signedIn = await consumeLoginCodeAndSignIn(
		c.env.DB,
		normalizedEmail,
		code,
		challenge,
	);
	if (!signedIn) {
		return c.json({ error: "Invalid or expired verification code" }, 400);
	}

	return c.json({ token: signedIn.token, user: userToJson(signedIn.user) });
});

app.get("/auth/magic-link/callback", async (c) => {
	const token = c.req.query("token") ?? "";
	const locale = c.req.query("locale");
	const live = HEX_TOKEN_RE.test(token)
		? await liveMagicLink(c.env.DB, token)
		: null;
	if (!live) {
		return authPage(c, buildMagicLinkExpiredPage(locale), 400);
	}
	return authPage(
		c,
		buildMagicLinkConfirmPage(token, locale, live.hasCode),
		200,
	);
});

app.post("/auth/magic-link/callback", async (c) => {
	const form = await c.req.parseBody().catch(() => null);
	const token = typeof form?.token === "string" ? form.token : "";
	const handoff = HEX_TOKEN_RE.test(token)
		? await createMagicLinkHandoff(c.env.DB, token)
		: null;
	if (!handoff) {
		const locale = typeof form?.locale === "string" ? form.locale : undefined;
		return authPage(c, buildMagicLinkExpiredPage(locale), 400);
	}

	return openApp(c, handoff, 303);
});

app.post("/auth/exchange", async (c) => {
	const body = await readJsonObject(c);
	const code = body?.code;
	const secret = loginSecret(body?.secret);
	if (typeof code !== "string" || !HEX_TOKEN_RE.test(code) || !secret) {
		return c.json({ error: "Invalid or expired login" }, 400);
	}

	const challenge = await sha256Url(secret);
	const signedIn = await exchangeAuthHandoff(c.env.DB, code, challenge);
	if (!signedIn) {
		return c.json({ error: "Invalid or expired login" }, 400);
	}

	return c.json({ token: signedIn.token, user: userToJson(signedIn.user) });
});

app.get("/auth/github", (c) => {
	const requested = c.req.query("challenge");
	const challenge = validChallenge(requested);
	if (!challenge) {
		return requested ? signInFailedPage(c, 400) : updateRequiredPage(c);
	}
	const nonce = generateToken();
	setCookie(c, OAUTH_COOKIE, nonce, {
		...oauthCookieOptions(c),
		maxAge: OAUTH_COOKIE_SECONDS,
	});
	const redirectUri = `${new URL(c.req.url).origin}/auth/github/callback`;
	const url = buildGithubAuthURL(
		c.env.GITHUB_CLIENT_ID,
		redirectUri,
		`${nonce}.${challenge}`,
	);
	c.header("Cache-Control", "no-store");
	return c.redirect(url, 302);
});

async function resolveGithubHandoff(
	db: D1Database,
	github: { id: number; login: string },
	emails: string[],
	challenge: string,
): Promise<string | null> {
	if (emails.length > 0) {
		const owners = await getUsersByEmails(db, emails);
		if (owners.length > 0) {
			const byEmail = new Map<string, UserRow>();
			for (const owner of owners) {
				if (owner.email) {
					byEmail.set(owner.email.toLowerCase(), owner);
				}
			}
			for (const email of emails) {
				const owner = byEmail.get(email.toLowerCase());
				if (owner) {
					return linkGithubAndCreateHandoff(
						db,
						owner.id,
						github.id,
						github.login,
						challenge,
					);
				}
			}
		}
	}
	const email = emails[0];
	let user: UserRow | null;
	try {
		user = await createUser(db, {
			githubId: github.id,
			githubUsername: github.login,
			email,
		});
	} catch (err) {
		console.error("[Risuko] GitHub user creation raced:", err);
		user =
			(await getUserByGithubId(db, github.id)) ??
			(email ? await getUserByEmail(db, email) : null);
	}
	return user ? createAuthHandoff(db, user.id, challenge) : null;
}

app.get("/auth/github/callback", async (c) => {
	const code = c.req.query("code");
	if (!code) {
		return signInFailedPage(c, 400);
	}

	const cookie = oauthCookieOptions(c);
	const nonce = getCookie(c, OAUTH_COOKIE, cookie.prefix);
	const state = OAUTH_STATE_RE.exec(c.req.query("state") ?? "");
	if (!state || !nonce || !sameText(state[1], nonce)) {
		return signInFailedPage(c, 400);
	}
	deleteCookie(c, OAUTH_COOKIE, cookie);

	if (!c.env.GITHUB_CLIENT_SECRET) {
		console.error("[Risuko] GITHUB_CLIENT_SECRET is not configured");
		return c.json(
			{ error: "GitHub OAuth is not configured on this server" },
			500,
		);
	}

	const limited = await throttle(c, {
		limiter: c.env.RATE_LIMITER,
		key: `gh:${clientIp(c)}`,
		cooldownSeconds: 15,
		cooldownMessage: TRY_LATER,
		limitMessage: TRY_LATER,
	});
	if (limited) {
		return limited;
	}

	const redirectUri = `${new URL(c.req.url).origin}/auth/github/callback`;
	const tokenResp = await exchangeGithubCode(
		code,
		c.env.GITHUB_CLIENT_ID,
		c.env.GITHUB_CLIENT_SECRET,
		redirectUri,
	);
	if (!tokenResp) {
		console.error("[Risuko] GitHub token exchange failed");
		return c.json(
			{
				error:
					"Failed to exchange GitHub code. Check your callback URL and OAuth app settings.",
			},
			500,
		);
	}

	console.log(
		"[Risuko] GitHub token exchange OK, scopes:",
		tokenResp.scope,
		"token_type:",
		tokenResp.token_type,
	);

	const ghUser = await getGithubUser(tokenResp.access_token);
	if (!ghUser) {
		console.error(
			"[Risuko] Failed to fetch GitHub user with token. Scopes:",
			tokenResp.scope,
		);
		return c.json(
			{
				error:
					"Failed to fetch GitHub user. Check that your OAuth app requests the user scope and that the token is valid.",
			},
			500,
		);
	}

	const user = await getUserByGithubId(c.env.DB, ghUser.id);
	let handoff: string | null = null;
	if (user?.email) {
		handoff = await createAuthHandoff(c.env.DB, user.id, state[2]);
	} else {
		const emails = await getGithubVerifiedEmails(tokenResp.access_token);
		if (user) {
			handoff = emails?.[0]
				? await setUserEmailAndCreateHandoff(
						c.env.DB,
						user.id,
						emails[0],
						state[2],
					)
				: await createAuthHandoff(c.env.DB, user.id, state[2]);
		} else if (emails) {
			handoff = await resolveGithubHandoff(c.env.DB, ghUser, emails, state[2]);
		}
	}
	if (!handoff) {
		return signInFailedPage(c, 502);
	}

	return openApp(c, handoff, 302);
});

app.get("/auth/me", authMiddleware, async (c) => {
	return c.json(userToJson(c.get("user")));
});

app.post("/auth/logout", async (c) => {
	const token = bearerToken(c);
	if (!token) {
		return c.json({ error: "Missing or invalid Authorization header" }, 401);
	}
	const deleted = await logoutSession(c.env.DB, token);
	if (!deleted) {
		return c.json({ error: "Invalid or expired session" }, 401);
	}
	return c.json({ success: true });
});

function parseSettings(raw: string): unknown {
	try {
		return JSON.parse(raw);
	} catch {
		return null;
	}
}

function parseRevEtag(header: string | undefined): number | null {
	if (!header) {
		return null;
	}
	const trimmed = header.trim().replace(/^W\//, "");
	const match = /^"rev-(\d+)"$/.exec(trimmed);
	if (!match) {
		return null;
	}
	const rev = Number(match[1]);
	return Number.isSafeInteger(rev) ? rev : null;
}

function checkClientAndToken(c: AppContext): string | Response {
	if (!fromCurrentClient(c)) {
		return c.json({ error: UPDATE_REQUIRED }, 403);
	}
	const token = bearerToken(c);
	if (!token) {
		return c.json({ error: "Missing or invalid Authorization header" }, 401);
	}
	return token;
}

app.get("/settings", async (c) => {
	const token = checkClientAndToken(c);
	if (token instanceof Response) {
		return token;
	}
	const { authorized, rows } = await getSettingsBySession(c.env.DB, token);
	if (!authorized) {
		return c.json({ error: "Invalid or expired session" }, 401);
	}
	rows.sort((a, b) =>
		a.category < b.category ? -1 : a.category > b.category ? 1 : 0,
	);
	let etagSource = "";
	const settingsParts: string[] = [];
	const timestampParts: string[] = [];
	const revParts: string[] = [];
	for (const row of rows) {
		const quotedKey = JSON.stringify(row.category);
		settingsParts.push(`${quotedKey}:${row.valid_json ? row.data : "null"}`);
		timestampParts.push(`${quotedKey}:${row.updated_at}`);
		revParts.push(`${quotedKey}:${row.rev}`);
		etagSource += `${row.category}:${row.rev};`;
	}
	const etag = `"all-${etagSource}"`;
	if (c.req.header("If-None-Match") === etag) {
		c.header("ETag", etag);
		return c.body(null, 304);
	}
	const payload = `{"settings":{${settingsParts.join(",")}},"timestamps":{${timestampParts.join(",")}},"revs":{${revParts.join(",")}}}`;
	return c.body(payload, 200, {
		"Content-Type": "application/json; charset=UTF-8",
		ETag: etag,
	});
});

const MAX_SETTINGS_BODY_BYTES = 1_900_000;

async function readBoundedText(
	req: Request,
	maxBytes: number,
): Promise<string | null> {
	const contentLengthHeader = req.headers.get("Content-Length");
	if (contentLengthHeader !== null) {
		const declared = Number(contentLengthHeader);
		if (Number.isFinite(declared) && declared > maxBytes) {
			return null;
		}
	}
	if (!req.body) {
		const raw = await req.text();
		if (
			raw.length > maxBytes ||
			TEXT_ENCODER.encode(raw).byteLength > maxBytes
		) {
			return null;
		}
		return raw;
	}
	const reader = req.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) {
			break;
		}
		total += value.byteLength;
		if (total > maxBytes) {
			await reader.cancel().catch(() => {});
			return null;
		}
		chunks.push(value);
	}
	if (chunks.length === 0) {
		return "";
	}
	if (chunks.length === 1) {
		return TEXT_DECODER.decode(chunks[0]);
	}
	const merged = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		merged.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return TEXT_DECODER.decode(merged);
}

app.put("/settings", async (c) => {
	const token = checkClientAndToken(c);
	if (token instanceof Response) {
		return token;
	}
	const raw = await readBoundedText(c.req.raw, MAX_SETTINGS_BODY_BYTES);
	if (raw === null) {
		return c.json({ error: "Payload too large" }, 413);
	}
	let body: { category?: unknown; data?: unknown; baseRev?: unknown } | null;
	try {
		body = JSON.parse(raw);
	} catch {
		return c.json({ error: "Invalid JSON body" }, 400);
	}
	const category = body?.category;
	const data = body?.data;
	const baseRev = body?.baseRev;
	if (typeof category !== "string" || !category || data === undefined) {
		return c.json({ error: "category and data are required" }, 400);
	}
	if (
		typeof baseRev !== "number" ||
		!Number.isSafeInteger(baseRev) ||
		baseRev < 0
	) {
		return c.json({ error: "baseRev is required" }, 400);
	}
	const serialized = JSON.stringify(data);
	const rejection = validateSettingsWrite(category, data, {
		withinStatsBudget:
			serialized !== undefined && serialized.length <= STATS_PART_BYTES,
	});
	if (rejection) {
		return c.json({ error: rejection }, 400);
	}
	const updatedAt = Math.floor(Date.now() / 1000);
	const written = await writeSettingsBySession(
		c.env.DB,
		token,
		category,
		serialized,
		baseRev,
		updatedAt,
	);
	if (written.status === "unauthorized") {
		return c.json({ error: "Invalid or expired session" }, 401);
	}
	if (written.status === "conflict") {
		const [current] = await getSettings(c.env.DB, written.userId, category);
		return c.json(
			{
				error: "Settings were changed on another device",
				rev: current?.rev ?? 0,
				updatedAt: current?.updated_at ?? 0,
				data: current ? parseSettings(current.data) : null,
			},
			409,
		);
	}
	c.header("ETag", `"rev-${written.rev}"`);
	return c.json({ success: true, updatedAt, rev: written.rev });
});

app.get("/settings/:category", async (c) => {
	const token = checkClientAndToken(c);
	if (token instanceof Response) {
		return token;
	}
	const category = c.req.param("category");
	const ifNoneMatchRev = parseRevEtag(c.req.header("If-None-Match"));
	const result = await getSettingCategoryBySession(
		c.env.DB,
		token,
		category,
		ifNoneMatchRev,
	);
	if (result.status === "unauthorized") {
		return c.json({ error: "Invalid or expired session" }, 401);
	}
	if (result.status === "not_found") {
		return c.json({ error: "Category not found" }, 404);
	}
	const etag = `"rev-${result.rev}"`;
	if (result.status === "not_modified") {
		c.header("ETag", etag);
		return c.body(null, 304);
	}
	if (!result.valid_json || result.data.trim() === "null") {
		return c.json({ error: "Corrupted data" }, 500);
	}
	const payload = `{"category":${JSON.stringify(category)},"data":${result.data},"updatedAt":${result.updated_at},"rev":${result.rev}}`;
	return c.body(payload, 200, {
		"Content-Type": "application/json; charset=UTF-8",
		ETag: etag,
	});
});

app.delete("/settings/:category", async (c) => {
	const token = checkClientAndToken(c);
	if (token instanceof Response) {
		return token;
	}
	const category = c.req.param("category");
	const authorized = await deleteSettingsBySession(c.env.DB, token, category);
	if (!authorized) {
		return c.json({ error: "Invalid or expired session" }, 401);
	}
	return c.json({ success: true });
});

app.delete("/settings", async (c) => {
	const token = checkClientAndToken(c);
	if (token instanceof Response) {
		return token;
	}
	const authorized = await deleteSettingsBySession(c.env.DB, token);
	if (!authorized) {
		return c.json({ error: "Invalid or expired session" }, 401);
	}
	return c.json({ success: true });
});

const SHARE_TTL_SECONDS = 60 * 60;
const MAX_SHARE_FILES = 256;

function sanitizeFileMeta(input: unknown): ShareFileMeta[] {
	if (!Array.isArray(input)) {
		return [];
	}
	const files: ShareFileMeta[] = [];
	const limit = Math.min(input.length, MAX_SHARE_FILES);
	for (let i = 0; i < limit; i += 1) {
		const entry = input[i];
		if (!entry || typeof entry !== "object") {
			continue;
		}
		const name = (entry as { name?: unknown }).name;
		const size = (entry as { size?: unknown }).size;
		if (typeof name !== "string") {
			continue;
		}
		files.push({
			name: name.slice(0, 1024),
			size: typeof size === "number" && Number.isFinite(size) ? size : 0,
		});
	}
	return files;
}

function parseFileMeta(raw: string | null): ShareFileMeta[] {
	if (!raw) {
		return [];
	}
	try {
		return sanitizeFileMeta(JSON.parse(raw));
	} catch {
		return [];
	}
}

function shareSessionToJson(
	session: ShareSessionRow,
	parsedFiles?: ShareFileMeta[],
) {
	return {
		shareId: session.id,
		deviceCode: session.device_code,
		direction: session.direction,
		ticket: session.ticket,
		files: parsedFiles ?? parseFileMeta(session.file_meta),
		expiresAt: session.expires_at,
	};
}

app.post("/share", async (c) => {
	const token = checkClientAndToken(c);
	if (token instanceof Response) {
		return token;
	}
	const userId = await getSessionUserId(c.env.DB, token);
	if (!userId) {
		return c.json({ error: "Invalid or expired session" }, 401);
	}
	const limited = await throttle(c, {
		limiter: c.env.RATE_LIMITER,
		key: `share:create:${clientIp(c)}`,
		cooldownSeconds: 2,
		cooldownMessage: SLOW_DOWN,
		limitMessage: RATE_LIMITED,
	});
	if (limited) {
		return limited;
	}

	const body = await readJsonObject(c);
	const ticket = body?.ticket;
	if (typeof ticket !== "string" || !ticket) {
		return c.json({ error: "ticket is required" }, 400);
	}

	const files = sanitizeFileMeta(body?.files);
	const expiresAt = Math.floor(Date.now() / 1000) + SHARE_TTL_SECONDS;

	const session = await createShareSession(c.env.DB, {
		ticket,
		fileMeta: files.length > 0 ? JSON.stringify(files) : null,
		userId,
		expiresAt,
	});

	const url = `${new URL(c.req.url).origin}/share/${session.device_code}`;
	return c.json({ ...shareSessionToJson(session, files), url });
});

app.get("/share/code/:code", async (c) => {
	const token = checkClientAndToken(c);
	if (token instanceof Response) {
		return token;
	}
	const code = c.req.param("code");
	if (!code) {
		return c.json({ error: "Missing device code" }, 400);
	}
	const result = await resolveShareBySession(c.env.DB, token, code);
	if (result.status === "unauthorized") {
		return c.json({ error: "Invalid or expired session" }, 401);
	}
	if (result.status === "not_found") {
		return c.json({ error: "Invalid or expired device code" }, 404);
	}
	return c.json(shareSessionToJson(result.session));
});

app.delete("/share/:id", async (c) => {
	const token = checkClientAndToken(c);
	if (token instanceof Response) {
		return token;
	}
	const id = c.req.param("id");
	if (!id) {
		return c.json({ error: "Missing share id" }, 400);
	}
	const result = await revokeShareBySession(c.env.DB, token, id);
	if (result === "unauthorized") {
		return c.json({ error: "Invalid or expired session" }, 401);
	}
	if (result === "forbidden") {
		return c.json({ error: "Not authorized to revoke this share" }, 403);
	}
	return c.json({ success: true });
});

app.get("/share/:id", async (c) => {
	const id = c.req.param("id");

	const wantsJson =
		c.req.query("format") === "json" ||
		(c.req.header("Accept") || "").includes("application/json");
	if (wantsJson) {
		if (!fromCurrentClient(c)) {
			return c.json({ error: UPDATE_REQUIRED }, 403);
		}
		const token = bearerToken(c);
		if (!token) {
			return c.json({ error: "Authentication required" }, 401);
		}
		const result = await resolveShareBySession(c.env.DB, token, id);
		if (result.status === "unauthorized") {
			return c.json({ error: "Authentication required" }, 401);
		}
		if (result.status === "not_found") {
			return c.json({ error: "Invalid or expired share link" }, 404);
		}
		return c.json(shareSessionToJson(result.session));
	}

	const session = await getShareSessionById(c.env.DB, id);

	if (!session) {
		return c.html(
			"<!doctype html><meta charset='utf-8'><title>Risuko</title><p style='font-family:system-ui;padding:32px'>This share link is invalid or has expired.</p>",
			404,
		);
	}

	const html = buildShareLandingPage({
		deviceCode: session.device_code,
		files: parseFileMeta(session.file_meta),
		deepLinkScheme: deepLinkScheme(c.env),
		locale: c.req.query("locale") ?? undefined,
	});
	return c.html(html);
});

app.all("*", (c) => {
	return c.json({ error: "Not found" }, 404);
});

export default {
	fetch: app.fetch,
	scheduled: async (event: ScheduledEvent, env: Env, ctx: ExecutionContext) => {
		console.log("[Risuko] scheduled cleanup started", event.cron);
		ctx.waitUntil(
			cleanupExpired(env.DB)
				.then((counts) =>
					console.log("[Risuko] scheduled cleanup removed:", counts),
				)
				.catch((err) => {
					console.error("[Risuko] scheduled cleanup failed:", err);
				}),
		);
	},
};
