import { escapeHtml, isChineseLocale } from "./email";

interface AuthPageCopy {
	title: string;
	confirmHeading: string;
	confirmBody: string;
	confirmButton: string;
	confirmHint: string;
	confirmHintLinkOnly: string;
	expiredHeading: string;
	expiredBody: string;
	failedHeading: string;
	failedBody: string;
	outdatedHeading: string;
	outdatedBody: string;
}

const enCopy: AuthPageCopy = {
	title: "Risuko Sync",
	confirmHeading: "Sign in to Risuko",
	confirmBody:
		"Press the button to finish signing in on this device. Risuko will open afterwards.",
	confirmButton: "Sign in",
	confirmHint:
		"Started in Risuko on another device? Open this email there, or type the code from the email into Risuko",
	confirmHintLinkOnly:
		"Started in Risuko on another device? Open this email there",
	expiredHeading: "This link is no longer valid",
	expiredBody:
		"It may have expired or been used already. Request a new one from Risuko.",
	failedHeading: "Sign-in could not be completed",
	failedBody: "Go back to Risuko and start signing in again.",
	outdatedHeading: "Update Risuko to sign in",
	outdatedBody:
		"This version of Risuko can no longer sign in. Install the latest version and try again.",
};

const zhCopy: AuthPageCopy = {
	title: "Risuko Sync",
	confirmHeading: "登录 Risuko",
	confirmBody: "点击按钮以在此设备上完成登录，随后将打开 Risuko。",
	confirmButton: "登录",
	confirmHint:
		"如果是在另一台设备的 Risuko 中开始登录，请在那台设备上打开此邮件，或在 Risuko 中输入邮件里的验证码",
	confirmHintLinkOnly:
		"如果是在另一台设备的 Risuko 中开始登录，请在那台设备上打开此邮件",
	expiredHeading: "此链接已失效",
	expiredBody: "链接可能已过期或已被使用，请在 Risuko 中重新获取。",
	failedHeading: "无法完成登录",
	failedBody: "请返回 Risuko 重新开始登录。",
	outdatedHeading: "请更新 Risuko 后再登录",
	outdatedBody: "此版本的 Risuko 已无法登录，请安装最新版本后重试。",
};

const PAGE_STYLE =
	"body{margin:0;min-height:100vh;display:grid;place-items:center;background:#111;color:#eee;font-family:system-ui,sans-serif}" +
	"main{max-width:420px;padding:32px;text-align:center}" +
	"h1{font-size:22px;margin:0 0 12px}" +
	"p{color:#aaa;font-size:15px;line-height:1.5;margin:0 0 24px}" +
	"button{font:inherit;font-weight:600;padding:14px 28px;border:0;border-radius:8px;background:#fff;color:#111;cursor:pointer}" +
	"form+p{font-size:13px;margin:24px 0 0}";

export const AUTH_PAGE_HEADERS = {
	"Cache-Control": "no-store",
	"Referrer-Policy": "no-referrer",
	"Content-Security-Policy":
		"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
	"X-Content-Type-Options": "nosniff",
};

function page(copy: AuthPageCopy, lang: string, body: string): string {
	return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="robots" content="noindex" />
<title>${copy.title}</title>
<style>${PAGE_STYLE}</style>
</head>
<body><main>${body}</main></body>
</html>`;
}

export function buildMagicLinkConfirmPage(
	magicToken: string,
	locale?: string,
	hasCode = true,
): string {
	const zh = isChineseLocale(locale);
	const copy = zh ? zhCopy : enCopy;
	return page(
		copy,
		zh ? "zh" : "en",
		`<h1>${copy.confirmHeading}</h1><p>${copy.confirmBody}</p>` +
			`<form method="post" action="/auth/magic-link/callback">` +
			`<input type="hidden" name="token" value="${escapeHtml(magicToken)}" />` +
			`<input type="hidden" name="locale" value="${zh ? "zh" : "en"}" />` +
			`<button type="submit">${copy.confirmButton}</button></form>` +
			`<p>${hasCode ? copy.confirmHint : copy.confirmHintLinkOnly}</p>`,
	);
}

export function buildMagicLinkExpiredPage(locale?: string): string {
	const zh = isChineseLocale(locale);
	const copy = zh ? zhCopy : enCopy;
	return page(
		copy,
		zh ? "zh" : "en",
		`<h1>${copy.expiredHeading}</h1><p>${copy.expiredBody}</p>`,
	);
}

export function buildSignInFailedPage(locale?: string): string {
	const zh = isChineseLocale(locale);
	const copy = zh ? zhCopy : enCopy;
	return page(
		copy,
		zh ? "zh" : "en",
		`<h1>${copy.failedHeading}</h1><p>${copy.failedBody}</p>`,
	);
}

export function buildUpdateRequiredPage(locale?: string): string {
	const zh = isChineseLocale(locale);
	const copy = zh ? zhCopy : enCopy;
	return page(
		copy,
		zh ? "zh" : "en",
		`<h1>${copy.outdatedHeading}</h1><p>${copy.outdatedBody}</p>`,
	);
}
