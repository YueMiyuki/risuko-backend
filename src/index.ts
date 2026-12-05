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
import { checkCooldown, clearCooldown } from "./cache";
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
	getSessionUserId,
	getSettingCategoryBySession,
	getSettings,
	getSettingsBySession,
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
	updateGithubUsernameAndCreateHandoff,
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
import {
	buildShareLandingPage,
	SHARE_NOT_FOUND_HEADERS,
	SHARE_PAGE_HEADERS,
	type ShareFileMeta,
} from "./share";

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

const SLOW_DOWN = "Too many requests. Please slow down.";
const RATE_LIMITED = "Rate limit exceeded. Please slow down.";
const TRY_LATER = "Too many requests. Please try again later.";

const EMAIL_RE = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;
const OTP_RE = /^\d{6}$/;
const HEX_TOKEN_RE = /^[0-9a-f]{64}$/;
const CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;
const OAUTH_STATE_RE = /^([0-9a-f]{64})\.([A-Za-z0-9_-]{43})$/;
const SAFE_LOCALE_RE = /^[A-Za-z0-9_-]{1,16}$/;
const OAUTH_COOKIE = "risuko_oauth";
const OAUTH_COOKIE_SECONDS = 10 * 60;
const MAX_EMAIL_LENGTH = 254;
const MAX_LOGIN_SECRET_LENGTH = 256;
const MAX_AUTH_BODY_BYTES = 8 * 1024;
const MAX_MAGIC_FORM_BYTES = 4 * 1024;
const MAX_SHARE_BODY_BYTES = 256 * 1024;
const MAX_SHARE_TICKET_LENGTH = 8192;
const MAX_SETTINGS_BODY_BYTES = 1_900_000;
const UNKNOWN_IP = "unknown";
const APP_WEB_HOSTS = new Set([
	"localhost",
	"tauri.localhost",
	"127.0.0.1",
	"[::1]",
]);

function prefersJson(accept: string | undefined): boolean {
	if (!accept) {
		return false;
	}
	let jsonQ = 0;
	let htmlQ = 0;
	for (const part of accept.split(",")) {
		const segments = part.split(";");
		const type = segments[0]?.trim().toLowerCase();
		if (type !== "application/json" && type !== "text/html") {
			continue;
		}
		let q = 1;
		for (let i = 1; i < segments.length; i += 1) {
			const param = segments[i].trim().toLowerCase();
			if (param.startsWith("q=")) {
				const parsed = Number(param.slice(2));
				q = Number.isFinite(parsed) && parsed >= 0 && parsed <= 1 ? parsed : 0;
				break;
			}
		}
		if (type === "application/json") {
			jsonQ = Math.max(jsonQ, q);
		} else {
			htmlQ = Math.max(htmlQ, q);
		}
	}
	return jsonQ > 0 && jsonQ > htmlQ;
}

function wantsJsonRequest(c: AppContext): boolean {
	return (
		c.req.query("format") === "json" || prefersJson(c.req.header("Accept"))
	);
}

const apiCors = cors();
for (const path of [
	"/",
	"/config",
	"/auth/magic-link",
	"/auth/verify-otp",
	"/auth/exchange",
	"/auth/me",
	"/auth/logout",
	"/settings",
	"/settings/*",
	"/share",
	"/share/code/*",
]) {
	app.use(path, apiCors);
}

app.use("/share/:id", async (c, next) => {
	if (c.req.method !== "GET" || wantsJsonRequest(c)) {
		return apiCors(c, next);
	}
	await next();
});

app.use("/auth/*", async (c, next) => {
	c.header("Cache-Control", "no-store");
	await next();
});

for (const path of ["/settings", "/settings/*"]) {
	app.use(path, async (c, next) => {
		c.header("Cache-Control", "private, no-cache");
		c.header("Vary", "Authorization");
		await next();
	});
}

for (const path of ["/share", "/share/*"]) {
	app.use(path, async (c, next) => {
		c.header("Cache-Control", "no-store");
		await next();
	});
}

app.onError((err, c) => {
	console.error(
		JSON.stringify({
			event: "unhandled_error",
			method: c.req.method,
			path: c.req.path,
			error: err instanceof Error ? err.message : String(err),
		}),
	);
	return c.json({ error: "Internal server error" }, 500);
});

function loginEmail(value: unknown): string | null {
	return typeof value === "string" &&
		value.length <= MAX_EMAIL_LENGTH &&
		EMAIL_RE.test(value) &&
		!/[\p{Cc}\p{Cs}]/u.test(value)
		? value.toLowerCase()
		: null;
}

function parsePositiveInt(raw: string | undefined): number | undefined {
	if (!raw) {
		return undefined;
	}
	const parsed = Number(raw);
	return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
}

function parseAcceptLanguage(header: string | undefined): string | undefined {
	const primary = header?.split(/[;,]/)[0]?.trim();
	return primary && SAFE_LOCALE_RE.test(primary) ? primary : undefined;
}

function resolveLocale(
	queryLocale: string | undefined,
	acceptLanguage: string | undefined,
): string | undefined {
	if (queryLocale && SAFE_LOCALE_RE.test(queryLocale)) {
		return queryLocale;
	}
	return parseAcceptLanguage(acceptLanguage);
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
		(await checkCooldown(opts.cooldownKey ?? opts.key, opts.cooldownSeconds))
	) {
		return c.json({ error: opts.cooldownMessage ?? opts.limitMessage }, 429);
	}
	const { success } = await opts.limiter.limit({ key: opts.key });
	if (!success) {
		return c.json({ error: opts.limitMessage }, 429);
	}
	return null;
}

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

async function readJsonObject(
	c: AppContext,
	maxBytes: number,
): Promise<
	{ ok: true; data: Record<string, unknown> } | { ok: false; status: 400 | 413 }
> {
	const raw = await readBoundedText(c.req.raw, maxBytes);
	if (raw === null) {
		return { ok: false, status: 413 };
	}
	try {
		const body: unknown = JSON.parse(raw);
		return body && typeof body === "object" && !Array.isArray(body)
			? { ok: true, data: body as Record<string, unknown> }
			: { ok: false, status: 400 };
	} catch {
		return { ok: false, status: 400 };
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

async function sha256Hex(text: string): Promise<string> {
	const digest = new Uint8Array(
		await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(text)),
	);
	let hex = "";
	for (const byte of digest) {
		hex += byte.toString(16).padStart(2, "0");
	}
	return hex;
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

function signInFailedPage(
	c: AppContext,
	status: 400 | 409 | 502 | 503,
): Response {
	const locale = parseAcceptLanguage(c.req.header("Accept-Language"));
	return c.html(buildSignInFailedPage(locale), status, AUTH_PAGE_HEADERS);
}

function updateRequiredPage(c: AppContext): Response {
	const locale = parseAcceptLanguage(c.req.header("Accept-Language"));
	return c.html(buildUpdateRequiredPage(locale), 400, AUTH_PAGE_HEADERS);
}

function openApp(c: AppContext, handoff: string, status: 302 | 303): Response {
	c.header("Cache-Control", "no-store");
	c.header("Referrer-Policy", "no-referrer");
	return c.redirect(`${deepLinkScheme(c.env)}://auth?code=${handoff}`, status);
}

function authPage(
	c: AppContext,
	html: string,
	status: 200 | 400 | 413,
): Response {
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
	const emailEnabled = !!(c.env.EMAIL && c.env.EMAIL_FROM);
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
	const parsed = await readJsonObject(c, MAX_AUTH_BODY_BYTES);
	if (!parsed.ok) {
		return c.json(
			{
				error:
					parsed.status === 413
						? "Payload too large"
						: "Valid email is required",
			},
			parsed.status,
		);
	}
	const body = parsed.data;
	const locale = typeof body.locale === "string" ? body.locale : undefined;
	const normalizedEmail = loginEmail(body.email);
	if (!normalizedEmail) {
		return c.json({ error: "Valid email is required" }, 400);
	}
	const challenge = validChallenge(body.challenge);
	if (!challenge) {
		return body.challenge == null
			? c.json({ error: UPDATE_REQUIRED }, 403)
			: c.json({ error: "Invalid login request" }, 400);
	}
	if (!c.env.EMAIL || !c.env.EMAIL_FROM) {
		return c.json({ error: "Email sign-in is not configured" }, 503);
	}

	const ip = clientIp(c);
	const requester = `${normalizedEmail}|${ip}`;
	const cooldownKey = `otp:${requester}`;

	const limited = await throttle(c, {
		limiter: c.env.OTP_LIMITER,
		key: requester,
		cooldownKey,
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
		serviceBudget: parsePositiveInt(c.env.LOGIN_EMAILS_SERVICE_PER_HOUR),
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
	if (locale && SAFE_LOCALE_RE.test(locale)) {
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
		console.error(
			JSON.stringify({ event: "magic_link_email_failed", error: message }),
		);
		await releaseMagicLinkToken(c.env.DB, issued.id).catch(() => {});
		if (!c.env.DISABLE_RATE_LIMIT) {
			await clearCooldown(cooldownKey);
		}
		return c.json({ error: "Failed to send verification email" }, 500);
	}

	return c.json({ success: true, linkOnly: !issued.code });
});

app.post("/auth/verify-otp", async (c) => {
	if (!fromCurrentClient(c)) {
		return c.json({ error: UPDATE_REQUIRED }, 403);
	}
	const parsed = await readJsonObject(c, MAX_AUTH_BODY_BYTES);
	if (!parsed.ok) {
		return c.json(
			{
				error:
					parsed.status === 413
						? "Payload too large"
						: "Email and code are required",
			},
			parsed.status,
		);
	}
	const body = parsed.data;
	const email = body.email;
	const code = body.code;
	if (
		typeof email !== "string" ||
		typeof code !== "string" ||
		!email ||
		!code
	) {
		return c.json({ error: "Email and code are required" }, 400);
	}
	const secret = loginSecret(body.secret);
	if (!secret) {
		return c.json(
			{
				error: "Sign-in session expired or invalid. Please request a new code.",
			},
			400,
		);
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
	const locale = resolveLocale(
		c.req.query("locale"),
		c.req.header("Accept-Language"),
	);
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
	const raw = await readBoundedText(c.req.raw, MAX_MAGIC_FORM_BYTES);
	const acceptLocale = parseAcceptLanguage(c.req.header("Accept-Language"));
	if (raw === null) {
		return authPage(c, buildMagicLinkExpiredPage(acceptLocale), 413);
	}
	const form = new URLSearchParams(raw);
	const token = form.get("token") ?? "";
	const handoff = HEX_TOKEN_RE.test(token)
		? await createMagicLinkHandoff(c.env.DB, token)
		: null;
	if (!handoff) {
		const locale = resolveLocale(
			form.get("locale") ?? undefined,
			c.req.header("Accept-Language"),
		);
		return authPage(c, buildMagicLinkExpiredPage(locale), 400);
	}

	return openApp(c, handoff, 303);
});

app.post("/auth/exchange", async (c) => {
	const parsed = await readJsonObject(c, MAX_AUTH_BODY_BYTES);
	if (!parsed.ok) {
		return c.json(
			{
				error:
					parsed.status === 413
						? "Payload too large"
						: "Invalid or expired login",
			},
			parsed.status,
		);
	}
	const body = parsed.data;
	const code = body.code;
	const secret = loginSecret(body.secret);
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
	if (!c.env.GITHUB_CLIENT_ID || !c.env.GITHUB_CLIENT_SECRET) {
		return signInFailedPage(c, 503);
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

type GithubHandoffResult =
	| { status: "ok"; code: string }
	| { status: "conflict" }
	| { status: "error" };

async function resolveGithubHandoff(
	db: D1Database,
	github: { id: number; login: string },
	emails: string[],
	challenge: string,
): Promise<GithubHandoffResult> {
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
					if (owner.github_id !== null && owner.github_id !== github.id) {
						return { status: "conflict" };
					}
					const code = await linkGithubAndCreateHandoff(
						db,
						owner.id,
						github.id,
						github.login,
						challenge,
					);
					return code ? { status: "ok", code } : { status: "conflict" };
				}
			}
		}
	}
	const email = emails[0];
	try {
		const user = await createUser(db, {
			githubId: github.id,
			githubUsername: github.login,
			email,
		});
		const code = await createAuthHandoff(db, user.id, challenge);
		return { status: "ok", code };
	} catch (err) {
		console.error(
			JSON.stringify({
				event: "github_user_create_raced",
				error: err instanceof Error ? err.message : String(err),
			}),
		);
		const byGithub = await getUserByGithubId(db, github.id);
		if (byGithub) {
			const code =
				byGithub.github_username !== github.login
					? await updateGithubUsernameAndCreateHandoff(
							db,
							byGithub.id,
							github.login,
							challenge,
						)
					: await createAuthHandoff(db, byGithub.id, challenge);
			return { status: "ok", code };
		}
		if (email) {
			const existing = await getUserByEmail(db, email);
			if (existing) {
				if (existing.github_id !== null) {
					return { status: "conflict" };
				}
				const code = await linkGithubAndCreateHandoff(
					db,
					existing.id,
					github.id,
					github.login,
					challenge,
				);
				return code ? { status: "ok", code } : { status: "conflict" };
			}
		}
		return { status: "error" };
	}
}

app.get("/auth/github/callback", async (c) => {
	const code = c.req.query("code");
	if (!code) {
		return signInFailedPage(c, 400);
	}

	const cookie = oauthCookieOptions(c);
	const nonce = getCookie(c, OAUTH_COOKIE, cookie.prefix);
	const state = OAUTH_STATE_RE.exec(c.req.query("state") ?? "");
	if (!state || !nonce || !(await sameText(state[1], nonce))) {
		return signInFailedPage(c, 400);
	}
	deleteCookie(c, OAUTH_COOKIE, cookie);

	if (!c.env.GITHUB_CLIENT_ID || !c.env.GITHUB_CLIENT_SECRET) {
		console.error(JSON.stringify({ event: "github_oauth_not_configured" }));
		return signInFailedPage(c, 503);
	}

	const redirectUri = `${new URL(c.req.url).origin}/auth/github/callback`;
	const tokenResp = await exchangeGithubCode(
		code,
		c.env.GITHUB_CLIENT_ID,
		c.env.GITHUB_CLIENT_SECRET,
		redirectUri,
	);
	if (!tokenResp) {
		console.error(JSON.stringify({ event: "github_token_exchange_failed" }));
		return signInFailedPage(c, 502);
	}

	console.log(
		JSON.stringify({
			event: "github_token_exchange_ok",
			scope: tokenResp.scope,
			tokenType: tokenResp.token_type,
		}),
	);

	const ghUser = await getGithubUser(tokenResp.access_token);
	if (!ghUser) {
		console.error(
			JSON.stringify({
				event: "github_user_fetch_failed",
				scope: tokenResp.scope,
			}),
		);
		return signInFailedPage(c, 502);
	}

	const user = await getUserByGithubId(c.env.DB, ghUser.id);
	let handoff: string | null = null;
	let conflict = false;
	if (user?.email) {
		handoff =
			user.github_username !== ghUser.login
				? await updateGithubUsernameAndCreateHandoff(
						c.env.DB,
						user.id,
						ghUser.login,
						state[2],
					)
				: await createAuthHandoff(c.env.DB, user.id, state[2]);
	} else {
		const emails = await getGithubVerifiedEmails(tokenResp.access_token);
		if (user) {
			const updatedUsername =
				user.github_username !== ghUser.login ? ghUser.login : undefined;
			if (emails?.[0]) {
				handoff = await setUserEmailAndCreateHandoff(
					c.env.DB,
					user.id,
					emails[0],
					state[2],
					updatedUsername,
				);
			} else if (updatedUsername !== undefined) {
				handoff = await updateGithubUsernameAndCreateHandoff(
					c.env.DB,
					user.id,
					updatedUsername,
					state[2],
				);
			} else {
				handoff = await createAuthHandoff(c.env.DB, user.id, state[2]);
			}
		} else if (emails) {
			const resolved = await resolveGithubHandoff(
				c.env.DB,
				ghUser,
				emails,
				state[2],
			);
			if (resolved.status === "ok") {
				handoff = resolved.code;
			} else if (resolved.status === "conflict") {
				conflict = true;
			}
		}
	}
	if (conflict) {
		return signInFailedPage(c, 409);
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

function parseIfNoneMatch(header: string | undefined): {
	any: boolean;
	tags: string[];
} {
	if (!header) {
		return { any: false, tags: [] };
	}
	const trimmed = header.trim();
	if (trimmed === "*") {
		return { any: true, tags: [] };
	}
	const tags: string[] = [];
	for (const part of trimmed.split(",")) {
		const token = part.trim();
		const match = /^(?:W\/)?("[^"]*")$/.exec(token);
		if (match) {
			tags.push(match[1]);
		}
	}
	return { any: false, tags };
}

function matchesIfNoneMatch(header: string | undefined, etag: string): boolean {
	const parsed = parseIfNoneMatch(header);
	if (parsed.any) {
		return true;
	}
	const opaque = etag.replace(/^W\//, "");
	return parsed.tags.includes(opaque);
}

function parseIfNoneMatchRevs(header: string | undefined): {
	any: boolean;
	revs: number[];
} {
	const parsed = parseIfNoneMatch(header);
	if (parsed.any) {
		return { any: true, revs: [] };
	}
	const revs: number[] = [];
	for (const tag of parsed.tags) {
		const match = /^"rev-(\d+)"$/.exec(tag);
		if (match) {
			const rev = Number(match[1]);
			if (Number.isSafeInteger(rev)) {
				revs.push(rev);
			}
		}
	}
	return { any: false, revs };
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
	const etag = `"all-${(await sha256Hex(etagSource)).slice(0, 32)}"`;
	if (matchesIfNoneMatch(c.req.header("If-None-Match"), etag)) {
		c.header("ETag", etag);
		return c.body(null, 304);
	}
	const payload = `{"settings":{${settingsParts.join(",")}},"timestamps":{${timestampParts.join(",")}},"revs":{${revParts.join(",")}}}`;
	return c.body(payload, 200, {
		"Content-Type": "application/json; charset=UTF-8",
		ETag: etag,
	});
});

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
			serialized !== undefined &&
			TEXT_ENCODER.encode(serialized).byteLength <= STATS_PART_BYTES,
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
	const inm = parseIfNoneMatchRevs(c.req.header("If-None-Match"));
	const result = await getSettingCategoryBySession(
		c.env.DB,
		token,
		category,
		inm.revs.length === 1 ? inm.revs[0] : null,
		inm.any,
	);
	if (result.status === "unauthorized") {
		return c.json({ error: "Invalid or expired session" }, 401);
	}
	if (result.status === "not_found") {
		return c.json({ error: "Category not found" }, 404);
	}
	const etag = `"rev-${result.rev}"`;
	if (result.status === "not_modified" || inm.revs.includes(result.rev)) {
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
			size:
				typeof size === "number" && Number.isSafeInteger(size) && size >= 0
					? size
					: 0,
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

	const parsed = await readJsonObject(c, MAX_SHARE_BODY_BYTES);
	if (!parsed.ok) {
		return c.json(
			{
				error:
					parsed.status === 413 ? "Payload too large" : "ticket is required",
			},
			parsed.status,
		);
	}
	const body = parsed.data;
	const ticket = body.ticket;
	if (
		typeof ticket !== "string" ||
		!ticket ||
		ticket.length > MAX_SHARE_TICKET_LENGTH
	) {
		return c.json(
			{ error: !ticket ? "ticket is required" : "ticket is too long" },
			400,
		);
	}

	const files = sanitizeFileMeta(body.files);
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

	if (wantsJsonRequest(c)) {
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
			SHARE_NOT_FOUND_HEADERS,
		);
	}

	const locale = resolveLocale(
		c.req.query("locale"),
		c.req.header("Accept-Language"),
	);
	const html = buildShareLandingPage({
		deviceCode: session.device_code,
		files: parseFileMeta(session.file_meta),
		deepLinkScheme: deepLinkScheme(c.env),
		locale,
	});
	return c.html(html, 200, SHARE_PAGE_HEADERS);
});

app.all("*", (c) => {
	return c.json({ error: "Not found" }, 404);
});

export default {
	fetch: app.fetch,
	async scheduled(controller: ScheduledController, env: Env): Promise<void> {
		console.log(
			JSON.stringify({
				event: "scheduled_cleanup_started",
				cron: controller.cron,
			}),
		);
		try {
			const counts = await cleanupExpired(env.DB);
			console.log(
				JSON.stringify({
					event: "scheduled_cleanup_completed",
					counts,
				}),
			);
		} catch (err) {
			console.error(
				JSON.stringify({
					event: "scheduled_cleanup_failed",
					error: err instanceof Error ? err.message : String(err),
				}),
			);
			throw err;
		}
	},
} satisfies ExportedHandler<Env>;
