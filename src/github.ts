interface GitHubTokenResponse {
	access_token: string;
	token_type: string;
	scope: string;
}

interface GitHubUserResponse {
	id: number;
	login: string;
}

interface GitHubEmailResponse {
	email: string;
	primary: boolean;
	verified: boolean;
}

const GITHUB_API_HEADERS = {
	Accept: "application/vnd.github+json",
	"X-GitHub-Api-Version": "2022-11-28",
	"User-Agent": "RisukoSync",
};

const MAX_ERROR_LOG_CHARS = 512;

async function readTruncatedErrorBody(response: Response): Promise<string> {
	try {
		return (await response.text()).slice(0, MAX_ERROR_LOG_CHARS);
	} catch {
		return "";
	}
}

export async function exchangeGithubCode(
	code: string,
	clientId: string,
	clientSecret: string,
	redirectUri: string,
): Promise<GitHubTokenResponse | null> {
	let result: unknown;
	try {
		const response = await fetch(
			"https://github.com/login/oauth/access_token",
			{
				method: "POST",
				headers: {
					Accept: "application/json",
					"Content-Type": "application/json",
				},
				body: JSON.stringify({
					client_id: clientId,
					client_secret: clientSecret,
					code,
					redirect_uri: redirectUri,
				}),
			},
		);

		if (!response.ok) {
			const body = await readTruncatedErrorBody(response);
			console.error(
				JSON.stringify({
					event: "github_token_exchange_http_error",
					status: response.status,
					body,
				}),
			);
			return null;
		}
		result = await response.json();
	} catch (err) {
		console.error(
			JSON.stringify({
				event: "github_token_exchange_failed",
				error: err instanceof Error ? err.message : String(err),
			}),
		);
		return null;
	}

	if (!result || typeof result !== "object") {
		console.error(
			JSON.stringify({ event: "github_token_exchange_invalid_payload" }),
		);
		return null;
	}
	const record = result as Record<string, unknown>;
	if (typeof record.access_token !== "string" || !record.access_token) {
		console.error(
			JSON.stringify({
				event: "github_token_exchange_no_token",
				oauthError: typeof record.error === "string" ? record.error : undefined,
			}),
		);
		return null;
	}
	return {
		access_token: record.access_token,
		token_type: typeof record.token_type === "string" ? record.token_type : "",
		scope: typeof record.scope === "string" ? record.scope : "",
	};
}

export async function getGithubUser(
	accessToken: string,
): Promise<GitHubUserResponse | null> {
	let result: unknown;
	try {
		const response = await fetch("https://api.github.com/user", {
			headers: {
				...GITHUB_API_HEADERS,
				Authorization: `Bearer ${accessToken}`,
			},
		});

		if (!response.ok) {
			const body = await readTruncatedErrorBody(response);
			console.error(
				JSON.stringify({
					event: "github_user_http_error",
					status: response.status,
					body,
				}),
			);
			return null;
		}
		result = await response.json();
	} catch (err) {
		console.error(
			JSON.stringify({
				event: "github_user_fetch_failed",
				error: err instanceof Error ? err.message : String(err),
			}),
		);
		return null;
	}

	if (!result || typeof result !== "object") {
		console.error(JSON.stringify({ event: "github_user_invalid_payload" }));
		return null;
	}
	const record = result as Record<string, unknown>;
	if (
		typeof record.id !== "number" ||
		!Number.isSafeInteger(record.id) ||
		typeof record.login !== "string" ||
		!record.login
	) {
		console.error(JSON.stringify({ event: "github_user_invalid_payload" }));
		return null;
	}
	return { id: record.id, login: record.login };
}

const MAX_GITHUB_EMAILS = 10;
const ASCII_EMAIL_RE = /^[\x21-\x7e]+$/;

export async function getGithubVerifiedEmails(
	accessToken: string,
): Promise<string[] | null> {
	let emails: unknown;
	try {
		const response = await fetch("https://api.github.com/user/emails", {
			headers: {
				...GITHUB_API_HEADERS,
				Authorization: `Bearer ${accessToken}`,
			},
		});
		if (!response.ok) {
			await response.body?.cancel();
			console.error(
				JSON.stringify({
					event: "github_emails_http_error",
					status: response.status,
				}),
			);
			return null;
		}
		emails = await response.json();
	} catch (err) {
		console.error(
			JSON.stringify({
				event: "github_emails_fetch_failed",
				error: err instanceof Error ? err.message : String(err),
			}),
		);
		return null;
	}
	if (!Array.isArray(emails)) {
		return null;
	}
	const verified = (emails as GitHubEmailResponse[])
		.filter(
			(entry) =>
				entry?.verified === true &&
				typeof entry.email === "string" &&
				ASCII_EMAIL_RE.test(entry.email),
		)
		.sort((a, b) => Number(b.primary === true) - Number(a.primary === true))
		.map((entry) => entry.email.toLowerCase());
	return [...new Set(verified)].slice(0, MAX_GITHUB_EMAILS);
}

export function buildGithubAuthURL(
	clientId: string,
	redirectUri: string,
	state?: string,
): string {
	const params = new URLSearchParams({
		client_id: clientId,
		redirect_uri: redirectUri,
		scope: "read:user user:email",
		response_type: "code",
	});
	if (state) {
		params.set("state", state);
	}
	return `https://github.com/login/oauth/authorize?${params.toString()}`;
}
