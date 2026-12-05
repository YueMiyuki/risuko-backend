interface EmailCopy {
	subject: string;
	greeting: string;
	magicLinkButton: string;
	otpLabel: string;
	footer: string;
	linkOnlyFooter: string;
}

const zhEmailCopy: EmailCopy = {
	subject: "你的 Risuko Sync 登录链接",
	greeting: "点击下方按钮立即登录：",
	magicLinkButton: "登录 Risuko",
	otpLabel: "或使用以下验证码：",
	footer: "该链接和验证码将在 10 分钟后过期。如非你本人操作，请忽略此邮件。",
	linkOnlyFooter:
		"该链接将在 10 分钟后过期。此邮箱的登录请求过于频繁，验证码已暂停发放，请使用上方链接登录。如非你本人操作，请忽略此邮件。",
};

const enEmailCopy: EmailCopy = {
	subject: "Your Risuko Sync login link",
	greeting: "Click the button below to sign in instantly:",
	magicLinkButton: "Sign in to Risuko",
	otpLabel: "Or use this verification code:",
	footer:
		"This link and code expire in 10 minutes. If you didn't request this, you can safely ignore this email.",
	linkOnlyFooter:
		"This link expires in 10 minutes. Too many sign-in emails were requested for this address, so codes are paused for now. Use the link above. If you didn't request this, you can safely ignore this email.",
};

export function escapeHtml(value: string): string {
	return value
		.replace(/&/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;")
		.replace(/'/g, "&#39;");
}

export function isChineseLocale(locale?: string): boolean {
	if (!locale) {
		return false;
	}
	const primary = locale.split(/[;,]/)[0]?.trim() ?? "";
	return /^zh(?:[-_]|$)/i.test(primary);
}

export function buildMagicLinkEmail(
	code: string | null,
	magicLinkUrl: string,
	locale?: string,
): { subject: string; html: string; text: string } {
	const copy = isChineseLocale(locale) ? zhEmailCopy : enEmailCopy;
	const footer = code ? copy.footer : copy.linkOnlyFooter;
	const codeText = code ? `${copy.otpLabel}\n${code}\n\n` : "";
	const codeHtml = code
		? `<p style="color: #4a4a4a; font-size: 14px;">${copy.otpLabel}</p>
        <div style="font-size: 32px; font-weight: bold; letter-spacing: 8px; text-align: center; padding: 20px; background: #f5f5f5; border-radius: 8px; margin: 12px 0;">
          ${escapeHtml(code)}
        </div>`
		: "";
	return {
		subject: copy.subject,
		text: `${copy.greeting}\n${magicLinkUrl}\n\n${codeText}${footer}\n`,
		html: `
      <div style="font-family: system-ui, sans-serif; max-width: 480px; margin: 0 auto; padding: 24px;">
        <h2 style="color: #1a1a1a;">Risuko Sync</h2>
        <p style="color: #4a4a4a; font-size: 16px;">${copy.greeting}</p>
        <a href="${escapeHtml(magicLinkUrl)}" style="display: block; text-align: center; padding: 16px 24px; background: #1a1a1a; color: #fff; text-decoration: none; border-radius: 8px; margin: 16px 0; font-weight: 500;">
          ${copy.magicLinkButton}
        </a>
        ${codeHtml}
        <p style="color: #888; font-size: 14px;">${footer}</p>
      </div>
    `,
	};
}
