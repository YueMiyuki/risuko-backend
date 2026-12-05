import type { Context, Next } from "hono";
import { getUserBySessionToken } from "./db";
import type { Env, Vars } from "./index";

export type AppContext = Context<{ Bindings: Env; Variables: Vars }>;

const MAX_BEARER_TOKEN_LENGTH = 128;

export function bearerToken(c: AppContext): string | null {
	const authHeader = c.req.header("Authorization");
	if (!authHeader?.startsWith("Bearer ")) {
		return null;
	}
	const token = authHeader.slice(7);
	return token && token.length <= MAX_BEARER_TOKEN_LENGTH ? token : null;
}

export const CLIENT_HEADER = "X-Risuko-Client";
export const MIN_CLIENT = 2;
export const UPDATE_REQUIRED =
	"This version of Risuko can no longer sign in or sync. Please update Risuko.";

export function fromCurrentClient(c: AppContext): boolean {
	return Number(c.req.header(CLIENT_HEADER)) >= MIN_CLIENT;
}

export async function authMiddleware(c: AppContext, next: Next) {
	if (!fromCurrentClient(c)) {
		return c.json({ error: UPDATE_REQUIRED }, 403);
	}
	return sessionMiddleware(c, next);
}

export async function sessionMiddleware(c: AppContext, next: Next) {
	const token = bearerToken(c);
	if (!token) {
		return c.json({ error: "Missing or invalid Authorization header" }, 401);
	}

	const user = await getUserBySessionToken(c.env.DB, token);
	if (!user) {
		return c.json({ error: "Invalid or expired session" }, 401);
	}

	c.set("userId", user.id);
	c.set("user", user);
	c.set("sessionToken", token);
	await next();
}
