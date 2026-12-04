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

export async function exchangeGithubCode(
	code: string,
	clientId: string,
	clientSecret: string,
	redirectUri: string,
): Promise<GitHubTokenResponse | null> {
	const response = await fetch("https://github.com/login/oauth/access_token", {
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
	});

	if (!response.ok) {
		console.error(
			"[Risuko] GitHub token exchange HTTP error:",
			response.status,
			await response.text(),
		);
		return null;
	}
	const result = (await response.json()) as GitHubTokenResponse;
	if (!result.access_token) {
		console.error(
			"[Risuko] GitHub token exchange returned no access_token:",
			result,
		);
		return null;
	}
	return result;
}

export async function getGithubUser(
	accessToken: string,
): Promise<GitHubUserResponse | null> {
	const response = await fetch("https://api.github.com/user", {
		headers: { ...GITHUB_API_HEADERS, Authorization: `Bearer ${accessToken}` },
	});

	if (!response.ok) {
		const body = await response.text();
		console.error(
			"[Risuko] GitHub user fetch HTTP error:",
			response.status,
			body,
		);
		return null;
	}
	return (await response.json()) as GitHubUserResponse;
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
				"[Risuko] GitHub emails fetch HTTP error:",
				response.status,
			);
			return null;
		}
		emails = await response.json();
	} catch (err) {
		console.error("[Risuko] GitHub emails fetch failed:", err);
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
