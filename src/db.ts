import type { D1Database } from "@cloudflare/workers-types";

const USER_COLUMNS = "id, email, github_id, github_username, created_at";
const USER_COLUMNS_WITH_ALIAS =
	"u.id, u.email, u.github_id, u.github_username, u.created_at";

const TEXT_ENCODER = new TextEncoder();
const TOKEN_HASH_PREFIX = "sha256:";

export const OTP_MAX_ATTEMPTS = 5;
export const LOGIN_CODES_PER_HOUR = 6;
export const LOGIN_EMAILS_PER_HOUR = 20;
export const LOGIN_EMAILS_PER_REQUESTER = 5;
export const LOGIN_EMAILS_PER_IP = 20;
export const LOGIN_EMAILS_SERVICE_PER_HOUR = 200;
export const SHARE_RETRY_SECONDS = 2 * 60;
const LOGIN_EMAIL_WINDOW_SECONDS = 60 * 60;
const AUTH_HANDOFF_TTL_SECONDS = 5 * 60;
const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60;

export interface UserRow {
	id: string;
	email: string | null;
	github_id: number | null;
	github_username: string | null;
	created_at: number;
}

export interface SettingsRow {
	user_id: string;
	category: string;
	data: string;
	updated_at: number;
	rev: number;
}

export type ShareDirection = "send" | "receive";

export interface ShareSessionRow {
	id: string;
	device_code: string;
	direction: ShareDirection;
	ticket: string | null;
	file_meta: string | null;
	user_id: string | null;
	expires_at: number;
	created_at: number;
	resolved_at: number | null;
}

const SHARE_SESSION_COLUMNS =
	"id, device_code, direction, ticket, file_meta, user_id, expires_at, created_at, resolved_at";

function unixNowSeconds(): number {
	return Math.floor(Date.now() / 1000);
}

function generateRandomBytes(byteLength: number): Uint8Array {
	const bytes = new Uint8Array(byteLength);
	crypto.getRandomValues(bytes);
	return bytes;
}

function generateRandomHexToken(byteLength: number): string {
	const bytes = generateRandomBytes(byteLength);
	let token = "";
	for (const byte of bytes) {
		token += byte.toString(16).padStart(2, "0");
	}
	return token;
}

async function sha256Hex(value: string): Promise<string> {
	const digest = new Uint8Array(
		await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(value)),
	);
	let hex = "";
	for (const byte of digest) {
		hex += byte.toString(16).padStart(2, "0");
	}
	return hex;
}

export async function hashToken(token: string): Promise<string> {
	return `${TOKEN_HASH_PREFIX}${await sha256Hex(token)}`;
}

async function tokenLookupPair(token: string): Promise<[string, string]> {
	const hashed = await hashToken(token);
	const legacy = token.startsWith(TOKEN_HASH_PREFIX) ? "" : token;
	return [hashed, legacy];
}

export function generateId(): string {
	return crypto.randomUUID();
}

export function generateToken(): string {
	return generateRandomHexToken(32);
}

const DEVICE_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const SHARE_DEVICE_CODE_RE = /^[0-9A-HJKMNP-TV-Z]{8}$/;

function shareLookupKey(key: string): {
	column: "device_code" | "id";
	value: string;
} {
	const trimmed = key.trim();
	const upper = trimmed.toUpperCase();
	if (SHARE_DEVICE_CODE_RE.test(upper)) {
		return { column: "device_code", value: upper };
	}
	return { column: "id", value: trimmed };
}

export function generateDeviceCode(): string {
	const bytes = generateRandomBytes(8);
	let code = "";
	for (const byte of bytes) {
		code += DEVICE_CODE_ALPHABET[byte % DEVICE_CODE_ALPHABET.length];
	}
	return code;
}

export function generateOTP(): string {
	const max = 900_000;
	const limit = Math.floor(0x1_0000_0000 / max) * max;
	const bytes = new Uint32Array(1);

	let value = 0;
	do {
		crypto.getRandomValues(bytes);
		value = bytes[0];
	} while (value >= limit);

	return String(100_000 + (value % max));
}

export interface IssuedLoginEmail {
	id: string;
	magicToken: string;
	code: string | null;
}

export async function createMagicLinkToken(
	db: D1Database,
	params: {
		email: string;
		code: string;
		expiresAt: number;
		challenge: string;
		requester?: string | null;
		serviceBudget?: number;
	},
): Promise<IssuedLoginEmail | null> {
	const id = generateId();
	const magicToken = generateToken();
	const magicTokenHash = await hashToken(magicToken);
	const email = params.email.toLowerCase();
	const requester = params.requester ?? null;
	const now = unixNowSeconds();
	const since = now - LOGIN_EMAIL_WINDOW_SECONDS;
	const serviceBudget =
		typeof params.serviceBudget === "number" &&
		Number.isSafeInteger(params.serviceBudget) &&
		params.serviceBudget > 0
			? params.serviceBudget
			: LOGIN_EMAILS_SERVICE_PER_HOUR;
	const row = await db
		.prepare(
			`WITH sent AS MATERIALIZED (
			   SELECT COUNT(*) AS mails,
			          COALESCE(SUM(code != ''), 0) AS codes,
			          COALESCE(SUM(requester = ?), 0) AS mine
			   FROM magic_link_tokens
			   WHERE email = ? AND created_at > ?
			 )
			 INSERT INTO magic_link_tokens
			   (id, email, code, attempts, magic_token, challenge, requester, expires_at, created_at)
			 SELECT ?, ?,
			        CASE WHEN sent.codes < ? THEN ? ELSE '' END,
			        CASE WHEN sent.codes < ? THEN 0 ELSE ? END,
			        ?, ?, ?, ?, ?
			 FROM sent
			 WHERE sent.mails < ? AND sent.mine < ?
			   AND (
			     ? IS NULL
			     OR (
			       SELECT COUNT(*) FROM (
			         SELECT 1 FROM magic_link_tokens
			         WHERE requester = ? AND created_at > ?
			         LIMIT ?
			       )
			     ) < ?
			   )
			   AND (
			     EXISTS (SELECT 1 FROM users WHERE email = ?)
			     OR (
			       SELECT COUNT(*) FROM (
			         SELECT 1 FROM magic_link_tokens
			         WHERE created_at > ?
			         LIMIT ?
			       )
			     ) < ?
			   )
			 RETURNING code`,
		)
		.bind(
			requester,
			email,
			since,
			id,
			email,
			LOGIN_CODES_PER_HOUR,
			params.code,
			LOGIN_CODES_PER_HOUR,
			OTP_MAX_ATTEMPTS,
			magicTokenHash,
			params.challenge,
			requester,
			params.expiresAt,
			now,
			LOGIN_EMAILS_PER_HOUR,
			LOGIN_EMAILS_PER_REQUESTER,
			requester,
			requester,
			since,
			LOGIN_EMAILS_PER_IP,
			LOGIN_EMAILS_PER_IP,
			email,
			since,
			serviceBudget,
			serviceBudget,
		)
		.first<{ code: string }>();
	return row ? { id, magicToken, code: row.code || null } : null;
}

export async function releaseMagicLinkToken(
	db: D1Database,
	id: string,
): Promise<void> {
	await db.batch([
		db
			.prepare(
				"DELETE FROM magic_link_tokens WHERE id = ? AND (code = '' OR attempts = 0)",
			)
			.bind(id),
		db.prepare("UPDATE magic_link_tokens SET used = 1 WHERE id = ?").bind(id),
	]);
}

export async function sameText(a: string, b: string): Promise<boolean> {
	const [hashA, hashB] = await Promise.all([
		crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(a)),
		crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(b)),
	]);
	if (typeof crypto.subtle.timingSafeEqual === "function") {
		return crypto.subtle.timingSafeEqual(hashA, hashB);
	}
	const viewA = new Uint8Array(hashA);
	const viewB = new Uint8Array(hashB);
	let diff = 0;
	for (let i = 0; i < viewA.length; i += 1) {
		diff |= viewA[i] ^ viewB[i];
	}
	return diff === 0;
}

export async function consumeLoginCodeAndSignIn(
	db: D1Database,
	email: string,
	code: string,
	challenge: string,
): Promise<SignedIn | null> {
	const normalized = email.toLowerCase();
	const { results } = await db
		.prepare(
			`UPDATE magic_link_tokens
			 SET attempts = attempts + 1
			 WHERE email = ? AND challenge = ? AND used = 0 AND expires_at > ? AND attempts < ?
			 RETURNING id, code`,
		)
		.bind(normalized, challenge, unixNowSeconds(), OTP_MAX_ATTEMPTS)
		.all<{ id: string; code: string }>();
	let matched: string | null = null;
	for (const candidate of results) {
		if (await sameText(candidate.code, code)) {
			matched = candidate.id;
		}
	}
	if (!matched) {
		return null;
	}
	const token = generateToken();
	const tokenHash = await hashToken(token);
	const now = unixNowSeconds();
	const batchResults = await db.batch<UserRow>([
		db
			.prepare(
				`INSERT INTO users (id, email, created_at)
				 SELECT ?, ?, ?
				 WHERE EXISTS (SELECT 1 FROM magic_link_tokens WHERE id = ? AND used = 0)
				 ON CONFLICT(email) DO NOTHING`,
			)
			.bind(generateId(), normalized, now, matched),
		db
			.prepare(
				`INSERT INTO sessions (token, user_id, expires_at, created_at)
				 SELECT ?, id, ?, ? FROM users
				 WHERE email = ?
				   AND EXISTS (SELECT 1 FROM magic_link_tokens WHERE id = ? AND used = 0)`,
			)
			.bind(tokenHash, now + SESSION_TTL_SECONDS, now, normalized, matched),
		db
			.prepare(
				"UPDATE magic_link_tokens SET used = 1 WHERE id = ? AND used = 0",
			)
			.bind(matched),
		db
			.prepare(
				`UPDATE magic_link_tokens SET used = 1
				 WHERE challenge = ? AND used = 0
				   AND EXISTS (SELECT 1 FROM sessions WHERE token = ?)`,
			)
			.bind(challenge, tokenHash),
		db
			.prepare(
				`DELETE FROM auth_handoffs
				 WHERE challenge = ?
				   AND EXISTS (SELECT 1 FROM sessions WHERE token = ?)`,
			)
			.bind(challenge, tokenHash),
		db
			.prepare(
				`SELECT ${USER_COLUMNS_WITH_ALIAS}
				 FROM sessions AS s
				 INNER JOIN users AS u ON u.id = s.user_id
				 WHERE s.token = ?
				 LIMIT 1`,
			)
			.bind(tokenHash),
	]);
	const user = batchResults.at(-1)?.results?.[0];
	return user ? { token, user } : null;
}

export async function createMagicLinkHandoff(
	db: D1Database,
	magicToken: string,
): Promise<string | null> {
	const [magicHash, magicLegacy] = await tokenLookupPair(magicToken);
	const code = generateToken();
	const codeHash = await hashToken(code);
	const now = unixNowSeconds();
	const results = await db.batch<{ code: string }>([
		db
			.prepare(
				`INSERT INTO users (id, email, created_at)
				 SELECT ?, email, ?
				 FROM magic_link_tokens
				 WHERE magic_token IN (?, ?) AND used = 0 AND expires_at > ? AND challenge IS NOT NULL
				 ON CONFLICT(email) DO NOTHING`,
			)
			.bind(generateId(), now, magicHash, magicLegacy, now),
		db
			.prepare(
				`INSERT INTO auth_handoffs (code, challenge, user_id, expires_at)
				 SELECT ?, m.challenge, u.id, ?
				 FROM magic_link_tokens AS m
				 INNER JOIN users AS u ON u.email = m.email
				 WHERE m.magic_token IN (?, ?) AND m.used = 0 AND m.expires_at > ? AND m.challenge IS NOT NULL
				 LIMIT 1
				 RETURNING code`,
			)
			.bind(
				codeHash,
				now + AUTH_HANDOFF_TTL_SECONDS,
				magicHash,
				magicLegacy,
				now,
			),
	]);
	return results[1]?.results?.[0] ? code : null;
}

export async function exchangeAuthHandoff(
	db: D1Database,
	code: string,
	challenge: string,
): Promise<SignedIn | null> {
	const [codeHash, codeLegacy] = await tokenLookupPair(code);
	const token = generateToken();
	const tokenHash = await hashToken(token);
	const now = unixNowSeconds();
	const results = await db.batch<UserRow>([
		db
			.prepare(
				`INSERT INTO sessions (token, user_id, expires_at, created_at)
				 SELECT ?, user_id, ?, ?
				 FROM auth_handoffs
				 WHERE code IN (?, ?) AND challenge = ? AND expires_at > ?
				 LIMIT 1`,
			)
			.bind(
				tokenHash,
				now + SESSION_TTL_SECONDS,
				now,
				codeHash,
				codeLegacy,
				challenge,
				now,
			),
		db
			.prepare(
				`UPDATE magic_link_tokens SET used = 1
				 WHERE challenge = ? AND used = 0
				   AND EXISTS (SELECT 1 FROM sessions WHERE token = ?)`,
			)
			.bind(challenge, tokenHash),
		db
			.prepare(
				`DELETE FROM auth_handoffs
				 WHERE challenge = ?
				   AND EXISTS (SELECT 1 FROM sessions WHERE token = ?)`,
			)
			.bind(challenge, tokenHash),
		db
			.prepare(
				`SELECT ${USER_COLUMNS_WITH_ALIAS}
				 FROM sessions AS s
				 INNER JOIN users AS u ON u.id = s.user_id
				 WHERE s.token = ?
				 LIMIT 1`,
			)
			.bind(tokenHash),
	]);
	const user = results.at(-1)?.results?.[0];
	return user ? { token, user } : null;
}

export async function consumeLoginCode(
	db: D1Database,
	email: string,
	code: string,
	challenge: string,
): Promise<boolean> {
	const { results } = await db
		.prepare(
			`UPDATE magic_link_tokens
			 SET attempts = attempts + 1
			 WHERE email = ? AND challenge = ? AND used = 0 AND expires_at > ? AND attempts < ?
			 RETURNING id, code`,
		)
		.bind(email.toLowerCase(), challenge, unixNowSeconds(), OTP_MAX_ATTEMPTS)
		.all<{ id: string; code: string }>();
	let matched: string | null = null;
	for (const candidate of results) {
		if (await sameText(candidate.code, code)) {
			matched = candidate.id;
		}
	}
	if (!matched) {
		return false;
	}
	const consumed = await db
		.prepare(
			"UPDATE magic_link_tokens SET used = 1 WHERE id = ? AND used = 0 RETURNING id",
		)
		.bind(matched)
		.first<{ id: string }>();
	return !!consumed;
}

export interface LiveMagicLink {
	email: string;
	challenge: string;
	hasCode: boolean;
}

export async function liveMagicLink(
	db: D1Database,
	magicToken: string,
): Promise<LiveMagicLink | null> {
	const [magicHash, magicLegacy] = await tokenLookupPair(magicToken);
	const row = await db
		.prepare(
			`SELECT email, challenge, (code != '' AND attempts < ?) AS typable
			 FROM magic_link_tokens
			 WHERE magic_token IN (?, ?) AND used = 0 AND expires_at > ? AND challenge IS NOT NULL
			 LIMIT 1`,
		)
		.bind(OTP_MAX_ATTEMPTS, magicHash, magicLegacy, unixNowSeconds())
		.first<{ email: string; challenge: string; typable: number }>();
	return row
		? { email: row.email, challenge: row.challenge, hasCode: !!row.typable }
		: null;
}

function upsertUserByEmail(db: D1Database, email: string, now: number) {
	return db
		.prepare(
			"INSERT INTO users (id, email, created_at) VALUES (?, ?, ?) ON CONFLICT(email) DO NOTHING",
		)
		.bind(generateId(), email, now);
}

export async function createAuthHandoff(
	db: D1Database,
	userId: string,
	challenge: string,
): Promise<string> {
	const code = generateToken();
	const codeHash = await hashToken(code);
	await db
		.prepare(
			"INSERT INTO auth_handoffs (code, challenge, user_id, expires_at) VALUES (?, ?, ?, ?)",
		)
		.bind(
			codeHash,
			challenge,
			userId,
			unixNowSeconds() + AUTH_HANDOFF_TTL_SECONDS,
		)
		.run();
	return code;
}

export async function createEmailHandoff(
	db: D1Database,
	email: string,
	challenge: string,
): Promise<string> {
	const code = generateToken();
	const codeHash = await hashToken(code);
	const now = unixNowSeconds();
	const normalized = email.toLowerCase();
	await db.batch([
		upsertUserByEmail(db, normalized, now),
		db
			.prepare(
				"INSERT INTO auth_handoffs (code, challenge, user_id, expires_at) SELECT ?, ?, id, ? FROM users WHERE email = ?",
			)
			.bind(codeHash, challenge, now + AUTH_HANDOFF_TTL_SECONDS, normalized),
	]);
	return code;
}

export async function redeemAuthHandoff(
	db: D1Database,
	code: string,
	challenge: string,
): Promise<string | null> {
	const [codeHash, codeLegacy] = await tokenLookupPair(code);
	const row = await db
		.prepare(
			"DELETE FROM auth_handoffs WHERE code IN (?, ?) AND challenge = ? AND expires_at > ? RETURNING user_id",
		)
		.bind(codeHash, codeLegacy, challenge, unixNowSeconds())
		.first<{ user_id: string }>();
	return row?.user_id ?? null;
}

export interface SignedIn {
	token: string;
	user: UserRow;
}

async function openSession(
	db: D1Database,
	challenge: string,
	column: "id" | "email",
	value: string,
): Promise<SignedIn | null> {
	const token = generateToken();
	const tokenHash = await hashToken(token);
	const now = unixNowSeconds();
	const results = await db.batch<UserRow>([
		...(column === "email" ? [upsertUserByEmail(db, value, now)] : []),
		db
			.prepare(
				"UPDATE magic_link_tokens SET used = 1 WHERE challenge = ? AND used = 0",
			)
			.bind(challenge),
		db.prepare("DELETE FROM auth_handoffs WHERE challenge = ?").bind(challenge),
		db
			.prepare(
				`INSERT INTO sessions (token, user_id, expires_at, created_at)
				 SELECT ?, id, ?, ? FROM users WHERE ${column} = ?`,
			)
			.bind(tokenHash, now + SESSION_TTL_SECONDS, now, value),
		db
			.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE ${column} = ?`)
			.bind(value),
	]);
	const user = results.at(-1)?.results?.[0];
	return user ? { token, user } : null;
}

export function signInWithEmail(
	db: D1Database,
	email: string,
	challenge: string,
): Promise<SignedIn | null> {
	return openSession(db, challenge, "email", email.toLowerCase());
}

export function signInUser(
	db: D1Database,
	userId: string,
	challenge: string,
): Promise<SignedIn | null> {
	return openSession(db, challenge, "id", userId);
}

export interface CleanupCounts {
	magicLinkTokens: number;
	sessions: number;
	shareSessions: number;
	authHandoffs: number;
}

export async function cleanupExpired(db: D1Database): Promise<CleanupCounts> {
	const now = unixNowSeconds();
	const results = await db.batch([
		db
			.prepare("DELETE FROM magic_link_tokens WHERE created_at <= ?")
			.bind(now - LOGIN_EMAIL_WINDOW_SECONDS),
		db.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now),
		db
			.prepare(
				"DELETE FROM share_sessions WHERE expires_at <= ? OR resolved_at <= ?",
			)
			.bind(now, now - SHARE_RETRY_SECONDS),
		db.prepare("DELETE FROM auth_handoffs WHERE expires_at <= ?").bind(now),
	]);
	return {
		magicLinkTokens: results[0]?.meta?.changes ?? 0,
		sessions: results[1]?.meta?.changes ?? 0,
		shareSessions: results[2]?.meta?.changes ?? 0,
		authHandoffs: results[3]?.meta?.changes ?? 0,
	};
}

export async function createShareSession(
	db: D1Database,
	params: {
		ticket: string;
		fileMeta?: string | null;
		userId?: string | null;
		expiresAt: number;
	},
): Promise<ShareSessionRow> {
	const id = generateId();
	const createdAt = unixNowSeconds();
	const fileMeta = params.fileMeta ?? null;
	const userId = params.userId ?? null;

	for (let attempt = 0; attempt < 5; attempt += 1) {
		const deviceCode = generateDeviceCode();
		try {
			await db
				.prepare(
					`INSERT INTO share_sessions
					 (id, device_code, direction, ticket, file_meta, user_id, expires_at, created_at)
					 VALUES (?, ?, 'send', ?, ?, ?, ?, ?)`,
				)
				.bind(
					id,
					deviceCode,
					params.ticket,
					fileMeta,
					userId,
					params.expiresAt,
					createdAt,
				)
				.run();
			return {
				id,
				device_code: deviceCode,
				direction: "send",
				ticket: params.ticket,
				file_meta: fileMeta,
				user_id: userId,
				expires_at: params.expiresAt,
				created_at: createdAt,
				resolved_at: null,
			};
		} catch (err) {
			const message = err instanceof Error ? err.message : String(err);
			if (!/UNIQUE/i.test(message)) {
				throw err;
			}
		}
	}
	throw new Error("Failed to allocate a unique device code");
}

export async function getShareSessionById(
	db: D1Database,
	id: string,
): Promise<ShareSessionRow | null> {
	const lookup = shareLookupKey(id);
	const now = unixNowSeconds();
	const result = await db
		.prepare(
			`SELECT ${SHARE_SESSION_COLUMNS}
			 FROM share_sessions
			 WHERE ${lookup.column} = ? AND expires_at > ?
			   AND (resolved_at IS NULL OR resolved_at > ?)
			 LIMIT 1`,
		)
		.bind(lookup.value, now, now - SHARE_RETRY_SECONDS)
		.first<ShareSessionRow>();
	return result ?? null;
}

export async function resolveShareSessionById(
	db: D1Database,
	id: string,
	resolverUserId: string,
): Promise<ShareSessionRow | null> {
	const now = unixNowSeconds();
	const lookup = shareLookupKey(id);
	const retrySince = now - SHARE_RETRY_SECONDS;

	const [pickupRes, ownRes] = await db.batch<ShareSessionRow>([
		db
			.prepare(
				`UPDATE share_sessions
				 SET resolved_at = COALESCE(resolved_at, ?)
				 WHERE ${lookup.column} = ? AND expires_at > ?
				   AND (user_id IS NULL OR user_id != ?)
				   AND (resolved_at IS NULL OR resolved_at > ?)
				 RETURNING ${SHARE_SESSION_COLUMNS}`,
			)
			.bind(now, lookup.value, now, resolverUserId, retrySince),
		db
			.prepare(
				`SELECT ${SHARE_SESSION_COLUMNS}
				 FROM share_sessions
				 WHERE ${lookup.column} = ? AND expires_at > ?
				   AND user_id = ?
				   AND (resolved_at IS NULL OR resolved_at > ?)
				 LIMIT 1`,
			)
			.bind(lookup.value, now, resolverUserId, retrySince),
	]);
	return pickupRes?.results?.[0] ?? ownRes?.results?.[0] ?? null;
}

export async function resolveShareBySession(
	db: D1Database,
	token: string,
	id: string,
): Promise<
	| { status: "unauthorized" }
	| { status: "not_found" }
	| { status: "ok"; session: ShareSessionRow }
> {
	const [tokenHash, tokenLegacy] = await tokenLookupPair(token);
	const now = unixNowSeconds();
	const lookup = shareLookupKey(id);
	const retrySince = now - SHARE_RETRY_SECONDS;

	const results = await db.batch<ShareSessionRow | { user_id: string }>([
		db
			.prepare(
				"SELECT user_id FROM sessions WHERE token IN (?, ?) AND expires_at > ? LIMIT 1",
			)
			.bind(tokenHash, tokenLegacy, now),
		db
			.prepare(
				`UPDATE share_sessions
				 SET resolved_at = COALESCE(resolved_at, ?)
				 WHERE ${lookup.column} = ? AND expires_at > ?
				   AND (resolved_at IS NULL OR resolved_at > ?)
				   AND EXISTS (SELECT 1 FROM sessions WHERE token IN (?, ?) AND expires_at > ?)
				   AND (
				     user_id IS NULL
				     OR user_id != (SELECT user_id FROM sessions WHERE token IN (?, ?) AND expires_at > ? LIMIT 1)
				   )
				 RETURNING ${SHARE_SESSION_COLUMNS}`,
			)
			.bind(
				now,
				lookup.value,
				now,
				retrySince,
				tokenHash,
				tokenLegacy,
				now,
				tokenHash,
				tokenLegacy,
				now,
			),
		db
			.prepare(
				`SELECT ${SHARE_SESSION_COLUMNS}
				 FROM share_sessions
				 WHERE ${lookup.column} = ? AND expires_at > ?
				   AND (resolved_at IS NULL OR resolved_at > ?)
				   AND user_id = (SELECT user_id FROM sessions WHERE token IN (?, ?) AND expires_at > ? LIMIT 1)
				 LIMIT 1`,
			)
			.bind(lookup.value, now, retrySince, tokenHash, tokenLegacy, now),
	]);
	if (!results[0]?.results?.[0]) {
		return { status: "unauthorized" };
	}
	const session =
		(results[1]?.results?.[0] as ShareSessionRow | undefined) ??
		(results[2]?.results?.[0] as ShareSessionRow | undefined);
	return session ? { status: "ok", session } : { status: "not_found" };
}

export async function revokeShareBySession(
	db: D1Database,
	token: string,
	id: string,
): Promise<"unauthorized" | "forbidden" | "ok"> {
	const [tokenHash, tokenLegacy] = await tokenLookupPair(token);
	const now = unixNowSeconds();
	const lookup = shareLookupKey(id);
	const retrySince = now - SHARE_RETRY_SECONDS;

	const results = await db.batch<{ user_id: string | null }>([
		db
			.prepare(
				"SELECT user_id FROM sessions WHERE token IN (?, ?) AND expires_at > ? LIMIT 1",
			)
			.bind(tokenHash, tokenLegacy, now),
		db
			.prepare(
				`SELECT user_id FROM share_sessions
				 WHERE ${lookup.column} = ? AND expires_at > ?
				   AND (resolved_at IS NULL OR resolved_at > ?)
				 LIMIT 1`,
			)
			.bind(lookup.value, now, retrySince),
		db
			.prepare(
				`DELETE FROM share_sessions
				 WHERE ${lookup.column} = ?
				   AND user_id = (SELECT user_id FROM sessions WHERE token IN (?, ?) AND expires_at > ? LIMIT 1)`,
			)
			.bind(lookup.value, tokenHash, tokenLegacy, now),
	]);
	const sessionRow = results[0]?.results?.[0];
	if (!sessionRow?.user_id) {
		return "unauthorized";
	}
	const shareRow = results[1]?.results?.[0];
	if (shareRow && shareRow.user_id !== sessionRow.user_id) {
		return "forbidden";
	}
	return "ok";
}

export async function deleteShareSession(
	db: D1Database,
	id: string,
): Promise<void> {
	await db.prepare("DELETE FROM share_sessions WHERE id = ?").bind(id).run();
}

export async function getUserByEmail(
	db: D1Database,
	email: string,
): Promise<UserRow | null> {
	const result = await db
		.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE email = ?`)
		.bind(email.toLowerCase())
		.first<UserRow>();
	return result ?? null;
}

export async function getUserById(
	db: D1Database,
	id: string,
): Promise<UserRow | null> {
	const result = await db
		.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE id = ?`)
		.bind(id)
		.first<UserRow>();
	return result ?? null;
}

export async function getUserByGithubId(
	db: D1Database,
	githubId: number,
): Promise<UserRow | null> {
	const result = await db
		.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE github_id = ?`)
		.bind(githubId)
		.first<UserRow>();
	return result ?? null;
}

export async function getUserBySessionToken(
	db: D1Database,
	token: string,
): Promise<UserRow | null> {
	const [tokenHash, tokenLegacy] = await tokenLookupPair(token);
	const result = await db
		.prepare(
			`SELECT ${USER_COLUMNS_WITH_ALIAS}
			 FROM sessions AS s
			 INNER JOIN users AS u ON u.id = s.user_id
			 WHERE s.token IN (?, ?) AND s.expires_at > ?
			 LIMIT 1`,
		)
		.bind(tokenHash, tokenLegacy, unixNowSeconds())
		.first<UserRow>();
	return result ?? null;
}

export async function createUser(
	db: D1Database,
	params: { email?: string; githubId?: number; githubUsername?: string },
): Promise<UserRow> {
	const id = generateId();
	const createdAt = unixNowSeconds();
	const email = params.email?.toLowerCase() ?? null;
	const githubId = params.githubId ?? null;
	const githubUsername = params.githubUsername ?? null;
	await db
		.prepare(
			"INSERT INTO users (id, email, github_id, github_username, created_at) VALUES (?, ?, ?, ?, ?)",
		)
		.bind(id, email, githubId, githubUsername, createdAt)
		.run();
	return {
		id,
		email,
		github_id: githubId,
		github_username: githubUsername,
		created_at: createdAt,
	};
}

export async function linkGithubAccount(
	db: D1Database,
	userId: string,
	githubId: number,
	githubUsername: string,
): Promise<void> {
	await db
		.prepare(
			"UPDATE OR IGNORE users SET github_id = ?, github_username = ? WHERE id = ? AND github_id IS NULL",
		)
		.bind(githubId, githubUsername, userId)
		.run();
}

export async function setUserEmailIfFree(
	db: D1Database,
	userId: string,
	email: string,
): Promise<void> {
	await db
		.prepare(
			`UPDATE OR IGNORE users SET email = ?
			 WHERE id = ? AND email IS NULL
			   AND NOT EXISTS (SELECT 1 FROM users WHERE email = ?)`,
		)
		.bind(email.toLowerCase(), userId, email.toLowerCase())
		.run();
}

export async function deleteSession(
	db: D1Database,
	token: string,
): Promise<void> {
	const [tokenHash, tokenLegacy] = await tokenLookupPair(token);
	await db
		.prepare("DELETE FROM sessions WHERE token IN (?, ?)")
		.bind(tokenHash, tokenLegacy)
		.run();
}

export async function getSettings(
	db: D1Database,
	userId: string,
	category?: string,
): Promise<SettingsRow[]> {
	const statement = category
		? db
				.prepare(
					"SELECT user_id, category, data, updated_at, rev FROM settings WHERE user_id = ? AND category = ?",
				)
				.bind(userId, category)
		: db
				.prepare(
					"SELECT user_id, category, data, updated_at, rev FROM settings WHERE user_id = ?",
				)
				.bind(userId);
	const result = await statement.all<SettingsRow>();
	return result.results ?? [];
}

function nextInitialRev(updatedAt: number, baseRev: number): number {
	return Math.max(Date.now(), updatedAt, baseRev + 1);
}

export async function writeSettings(
	db: D1Database,
	userId: string,
	category: string,
	data: string,
	baseRev: number,
	updatedAt: number,
): Promise<number | null> {
	const initialRev = nextInitialRev(updatedAt, baseRev);
	const row = await db
		.prepare(
			`INSERT INTO settings (user_id, category, data, updated_at, rev)
			 VALUES (
			   ?, ?, ?, ?,
			   MAX(?, COALESCE((SELECT MAX(rev) FROM settings WHERE user_id = ?), 0) + 1)
			 )
			 ON CONFLICT(user_id, category) DO UPDATE
			   SET data = excluded.data, updated_at = excluded.updated_at, rev = settings.rev + 1
			   WHERE settings.rev = ?
			 RETURNING rev`,
		)
		.bind(userId, category, data, updatedAt, initialRev, userId, baseRev)
		.first<{ rev: number }>();
	return row?.rev ?? null;
}

export async function getUsersByEmails(
	db: D1Database,
	emails: string[],
): Promise<UserRow[]> {
	if (emails.length === 0) {
		return [];
	}
	const placeholders = emails.map(() => "?").join(", ");
	const normalized = emails.map((email) => email.toLowerCase());
	const result = await db
		.prepare(
			`SELECT ${USER_COLUMNS} FROM users WHERE email IN (${placeholders})`,
		)
		.bind(...normalized)
		.all<UserRow>();
	return result.results ?? [];
}

export async function linkGithubAndCreateHandoff(
	db: D1Database,
	userId: string,
	githubId: number,
	githubUsername: string,
	challenge: string,
): Promise<string | null> {
	const code = generateToken();
	const codeHash = await hashToken(code);
	const results = await db.batch<{ code: string }>([
		db
			.prepare(
				"UPDATE OR IGNORE users SET github_id = ?, github_username = ? WHERE id = ? AND github_id IS NULL",
			)
			.bind(githubId, githubUsername, userId),
		db
			.prepare(
				`INSERT INTO auth_handoffs (code, challenge, user_id, expires_at)
				 SELECT ?, ?, id, ?
				 FROM users
				 WHERE id = ? AND github_id = ?
				 RETURNING code`,
			)
			.bind(
				codeHash,
				challenge,
				unixNowSeconds() + AUTH_HANDOFF_TTL_SECONDS,
				userId,
				githubId,
			),
	]);
	return results[1]?.results?.[0] ? code : null;
}

export async function updateGithubUsernameAndCreateHandoff(
	db: D1Database,
	userId: string,
	githubUsername: string,
	challenge: string,
): Promise<string> {
	const code = generateToken();
	const codeHash = await hashToken(code);
	await db.batch([
		db
			.prepare("UPDATE users SET github_username = ? WHERE id = ?")
			.bind(githubUsername, userId),
		db
			.prepare(
				"INSERT INTO auth_handoffs (code, challenge, user_id, expires_at) VALUES (?, ?, ?, ?)",
			)
			.bind(
				codeHash,
				challenge,
				userId,
				unixNowSeconds() + AUTH_HANDOFF_TTL_SECONDS,
			),
	]);
	return code;
}

export async function setUserEmailAndCreateHandoff(
	db: D1Database,
	userId: string,
	email: string,
	challenge: string,
	githubUsername?: string,
): Promise<string> {
	const code = generateToken();
	const codeHash = await hashToken(code);
	const normalized = email.toLowerCase();
	await db.batch([
		...(githubUsername !== undefined
			? [
					db
						.prepare("UPDATE users SET github_username = ? WHERE id = ?")
						.bind(githubUsername, userId),
				]
			: []),
		db
			.prepare(
				`UPDATE OR IGNORE users SET email = ?
				 WHERE id = ? AND email IS NULL
				   AND NOT EXISTS (SELECT 1 FROM users WHERE email = ?)`,
			)
			.bind(normalized, userId, normalized),
		db
			.prepare(
				"INSERT INTO auth_handoffs (code, challenge, user_id, expires_at) VALUES (?, ?, ?, ?)",
			)
			.bind(
				codeHash,
				challenge,
				userId,
				unixNowSeconds() + AUTH_HANDOFF_TTL_SECONDS,
			),
	]);
	return code;
}

export async function getSessionUserId(
	db: D1Database,
	token: string,
): Promise<string | null> {
	const [tokenHash, tokenLegacy] = await tokenLookupPair(token);
	const row = await db
		.prepare(
			"SELECT user_id FROM sessions WHERE token IN (?, ?) AND expires_at > ? LIMIT 1",
		)
		.bind(tokenHash, tokenLegacy, unixNowSeconds())
		.first<{ user_id: string }>();
	return row?.user_id ?? null;
}

export async function logoutSession(
	db: D1Database,
	token: string,
): Promise<boolean> {
	const [tokenHash, tokenLegacy] = await tokenLookupPair(token);
	const row = await db
		.prepare(
			"DELETE FROM sessions WHERE token IN (?, ?) AND expires_at > ? RETURNING token",
		)
		.bind(tokenHash, tokenLegacy, unixNowSeconds())
		.first<{ token: string }>();
	return !!row;
}

export interface SessionSettingsRow {
	category: string;
	data: string;
	valid_json: number;
	updated_at: number;
	rev: number;
}

export interface SessionSettingsResult {
	authorized: boolean;
	rows: SessionSettingsRow[];
}

export async function getSettingsBySession(
	db: D1Database,
	token: string,
): Promise<SessionSettingsResult> {
	const [tokenHash, tokenLegacy] = await tokenLookupPair(token);
	const { results } = await db
		.prepare(
			`SELECT s.user_id, st.category, st.data, json_valid(st.data) AS valid_json, st.updated_at, st.rev
			 FROM sessions AS s
			 LEFT JOIN settings AS st ON st.user_id = s.user_id
			 WHERE s.token IN (?, ?) AND s.expires_at > ?`,
		)
		.bind(tokenHash, tokenLegacy, unixNowSeconds())
		.all<{
			user_id: string;
			category: string | null;
			data: string | null;
			valid_json: number | null;
			updated_at: number | null;
			rev: number | null;
		}>();
	if (results.length === 0) {
		return { authorized: false, rows: [] };
	}
	const rows: SessionSettingsRow[] = [];
	for (const row of results) {
		if (
			row.category !== null &&
			row.data !== null &&
			row.updated_at !== null &&
			row.rev !== null
		) {
			rows.push({
				category: row.category,
				data: row.data,
				valid_json: row.valid_json ?? 0,
				updated_at: row.updated_at,
				rev: row.rev,
			});
		}
	}
	return { authorized: true, rows };
}

export type SessionCategorySettingResult =
	| { status: "unauthorized" }
	| { status: "not_found" }
	| { status: "not_modified"; rev: number; updated_at: number }
	| {
			status: "ok";
			data: string;
			valid_json: number;
			rev: number;
			updated_at: number;
	  };

export async function getSettingCategoryBySession(
	db: D1Database,
	token: string,
	category: string,
	ifNoneMatchRev: number | null = null,
	matchAny = false,
): Promise<SessionCategorySettingResult> {
	const [tokenHash, tokenLegacy] = await tokenLookupPair(token);
	const matchAnyFlag = matchAny ? 1 : 0;
	const row = await db
		.prepare(
			`SELECT s.user_id,
			        st.category,
			        CASE WHEN ? = 1 OR st.rev = ? THEN NULL ELSE st.data END AS data,
			        CASE WHEN ? = 1 OR st.rev = ? THEN 1 ELSE json_valid(st.data) END AS valid_json,
			        st.updated_at,
			        st.rev
			 FROM sessions AS s
			 LEFT JOIN settings AS st ON st.user_id = s.user_id AND st.category = ?
			 WHERE s.token IN (?, ?) AND s.expires_at > ?
			 LIMIT 1`,
		)
		.bind(
			matchAnyFlag,
			ifNoneMatchRev,
			matchAnyFlag,
			ifNoneMatchRev,
			category,
			tokenHash,
			tokenLegacy,
			unixNowSeconds(),
		)
		.first<{
			user_id: string;
			category: string | null;
			data: string | null;
			valid_json: number | null;
			updated_at: number | null;
			rev: number | null;
		}>();
	if (!row) {
		return { status: "unauthorized" };
	}
	if (row.category === null || row.rev === null || row.updated_at === null) {
		return { status: "not_found" };
	}
	if (
		row.data === null &&
		(matchAny || (ifNoneMatchRev !== null && row.rev === ifNoneMatchRev))
	) {
		return { status: "not_modified", rev: row.rev, updated_at: row.updated_at };
	}
	return {
		status: "ok",
		data: row.data ?? "",
		valid_json: row.valid_json ?? 0,
		rev: row.rev,
		updated_at: row.updated_at,
	};
}

export type SessionWriteSettingsResult =
	| { status: "unauthorized" }
	| { status: "conflict"; userId: string }
	| { status: "ok"; rev: number };

export async function writeSettingsBySession(
	db: D1Database,
	token: string,
	category: string,
	data: string,
	baseRev: number,
	updatedAt: number,
): Promise<SessionWriteSettingsResult> {
	const [tokenHash, tokenLegacy] = await tokenLookupPair(token);
	const now = unixNowSeconds();
	const initialRev = nextInitialRev(updatedAt, baseRev);
	const results = await db.batch<{ user_id?: string; rev?: number }>([
		db
			.prepare(
				"SELECT user_id FROM sessions WHERE token IN (?, ?) AND expires_at > ? LIMIT 1",
			)
			.bind(tokenHash, tokenLegacy, now),
		db
			.prepare(
				`INSERT INTO settings (user_id, category, data, updated_at, rev)
				 SELECT
				   s.user_id, ?, ?, ?,
				   MAX(?, COALESCE((SELECT MAX(rev) FROM settings WHERE user_id = s.user_id), 0) + 1)
				 FROM sessions AS s
				 WHERE s.token IN (?, ?) AND s.expires_at > ?
				 LIMIT 1
				 ON CONFLICT(user_id, category) DO UPDATE
				   SET data = excluded.data, updated_at = excluded.updated_at, rev = settings.rev + 1
				   WHERE settings.rev = ?
				 RETURNING rev`,
			)
			.bind(
				category,
				data,
				updatedAt,
				initialRev,
				tokenHash,
				tokenLegacy,
				now,
				baseRev,
			),
	]);
	const userId = results[0]?.results?.[0]?.user_id;
	if (!userId) {
		return { status: "unauthorized" };
	}
	const rev = results[1]?.results?.[0]?.rev;
	if (rev === undefined) {
		return { status: "conflict", userId };
	}
	return { status: "ok", rev };
}

export async function deleteSettingsBySession(
	db: D1Database,
	token: string,
	category?: string,
): Promise<boolean> {
	const [tokenHash, tokenLegacy] = await tokenLookupPair(token);
	const now = unixNowSeconds();
	const deleteStmt = category
		? db
				.prepare(
					`DELETE FROM settings
					 WHERE user_id = (SELECT user_id FROM sessions WHERE token IN (?, ?) AND expires_at > ? LIMIT 1)
					   AND category = ?`,
				)
				.bind(tokenHash, tokenLegacy, now, category)
		: db
				.prepare(
					`DELETE FROM settings
					 WHERE user_id = (SELECT user_id FROM sessions WHERE token IN (?, ?) AND expires_at > ? LIMIT 1)`,
				)
				.bind(tokenHash, tokenLegacy, now);
	const results = await db.batch<{ user_id: string }>([
		db
			.prepare(
				"SELECT user_id FROM sessions WHERE token IN (?, ?) AND expires_at > ? LIMIT 1",
			)
			.bind(tokenHash, tokenLegacy, now),
		deleteStmt,
	]);
	return !!results[0]?.results?.[0];
}

export async function deleteSettings(
	db: D1Database,
	userId: string,
	category?: string,
): Promise<void> {
	if (category) {
		await db
			.prepare("DELETE FROM settings WHERE user_id = ? AND category = ?")
			.bind(userId, category)
			.run();
	} else {
		await db
			.prepare("DELETE FROM settings WHERE user_id = ?")
			.bind(userId)
			.run();
	}
}
