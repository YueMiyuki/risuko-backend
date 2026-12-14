type Validator = (value: unknown) => boolean;

const TEXT_ENCODER = new TextEncoder();

const PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const BLOCKED_SYNC_KEYS = new Set([
	"cookie",
	"header",
	"rpc-secret",
	"pbh-rpc-secret",
	"external-engine-secret",
	"saved-credentials",
	"ftp-passwd",
	"sftp-passwd",
	"sftp-private-key",
	"sftp-private-key-passphrase",
	"completion-script-enabled",
	"completion-script-command",
	"completion-script-args",
	"dir",
	"netrc-path",
	"load-cookies",
	"file-category-dirs",
	"task-routing-rules",
	"log-dir-override",
	"rpc-allow-any-dir",
	"rpc-host",
	"legal-accepted",
	"clipboard-watch-notice-seen",
	"default-client-off",
]);

const SECRET_KEY_PARTS = [
	"passwd",
	"password",
	"passphrase",
	"secret",
	"token",
	"cookie",
	"private-key",
	"authorization",
	"header",
];

const BLOCKED_FOLDED_KEYS = new Set([
	"rpcallowanydir",
	"rpchost",
	"usenetprofiles",
	"uploadsinkid",
	"risukoseedinplace",
	"risukorpcuntrusted",
	"savedcredentials",
	"completionscriptenabled",
	"completionscriptcommand",
	"completionscriptargs",
	"dir",
	"netrcpath",
	"loadcookies",
	"filecategorydirs",
	"taskroutingrules",
	"logdiroverride",
	"legalaccepted",
	"clipboardwatchnoticeseen",
	"defaultclientoff",
]);

function isDisallowedDynamicKey(key: string): boolean {
	if (PROTO_KEYS.has(key)) {
		return true;
	}
	const lower = key.toLowerCase();
	if (BLOCKED_SYNC_KEYS.has(lower) || lower.startsWith("cloud-sync-")) {
		return true;
	}
	for (const part of SECRET_KEY_PARTS) {
		if (lower.includes(part)) {
			return true;
		}
	}
	const folded = lower.replace(/[^a-z0-9]/g, "");
	return (
		folded.includes("privatekey") ||
		folded.startsWith("risukocompletionscript") ||
		folded.startsWith("cloudsync") ||
		BLOCKED_FOLDED_KEYS.has(folded)
	);
}

function hasEmbeddedCredentials(raw: string): boolean {
	const trimmed = raw.trim();
	if (!trimmed) {
		return false;
	}
	const schemeEnd = trimmed.indexOf("://");
	const rest = schemeEnd >= 0 ? trimmed.slice(schemeEnd + 3) : trimmed;
	const authorityEnd = rest.search(/[/?#]/);
	const authority = authorityEnd >= 0 ? rest.slice(0, authorityEnd) : rest;
	return authority.includes("@");
}

const bool: Validator = (v) =>
	typeof v === "boolean" ||
	v === 0 ||
	v === 1 ||
	v === "true" ||
	v === "false" ||
	v === "0" ||
	v === "1";

const str =
	(maxLen: number): Validator =>
	(v) =>
		typeof v === "string" && v.length <= maxLen;

const proxyStr =
	(maxLen: number): Validator =>
	(v) =>
		typeof v === "string" && v.length <= maxLen && !hasEmbeddedCredentials(v);

const scalar =
	(maxLen = 32): Validator =>
	(v) =>
		typeof v === "boolean" ||
		(typeof v === "number" && Number.isFinite(v)) ||
		(typeof v === "string" && v.length <= maxLen);

const nullable =
	(inner: Validator): Validator =>
	(v) =>
		v === null || inner(v);

const strArr =
	(maxItems: number, itemLen: number): Validator =>
	(v) =>
		Array.isArray(v) &&
		v.length <= maxItems &&
		v.every((item) => typeof item === "string" && item.length <= itemLen);

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
	typeof v === "object" && v !== null && !Array.isArray(v);

const flatRecord = (
	maxKeys: number,
	keyLen: number,
	valueLen: number,
	opts?: { rejectUrlCredentials?: boolean },
): Validator => {
	const valueValidator = scalar(valueLen);
	return (v) => {
		if (!isPlainObject(v)) {
			return false;
		}
		let count = 0;
		for (const key in v) {
			if (!Object.hasOwn(v, key)) {
				continue;
			}
			count += 1;
			if (
				count > maxKeys ||
				key.length > keyLen ||
				isDisallowedDynamicKey(key)
			) {
				return false;
			}
			const value = v[key];
			if (value !== null && !valueValidator(value)) {
				return false;
			}
			if (
				opts?.rejectUrlCredentials &&
				typeof value === "string" &&
				(key.toLowerCase().includes("proxy") || value.includes("://")) &&
				hasEmbeddedCredentials(value)
			) {
				return false;
			}
		}
		return true;
	};
};

export const STATS_PART_BYTES = 1_900_000;

const jsonObject =
	(maxBytes: number): Validator =>
	(v) => {
		if (!isPlainObject(v)) {
			return false;
		}
		return TEXT_ENCODER.encode(JSON.stringify(v)).byteLength <= maxBytes;
	};

const shape =
	(fields: Record<string, Validator>): Validator =>
	(v) => {
		if (!isPlainObject(v)) {
			return false;
		}
		for (const key in v) {
			if (!Object.hasOwn(v, key)) {
				continue;
			}
			if (
				PROTO_KEYS.has(key) ||
				!Object.hasOwn(fields, key) ||
				!fields[key](v[key])
			) {
				return false;
			}
		}
		return true;
	};

const arrayOf =
	(maxItems: number, item: Validator): Validator =>
	(v) =>
		Array.isArray(v) && v.length <= maxItems && v.every(item);

const proxyHttpProfile = shape({
	enable: bool,
	server: proxyStr(2048),
	bypass: str(4096),
	scope: strArr(8, 32),
});

const proxyP2pUdp = shape({
	server: proxyStr(2048),
	bypass: str(4096),
});

const proxyP2pProfile = shape({
	enable: bool,
	server: proxyStr(2048),
	bypass: str(4096),
	udp: proxyP2pUdp,
});

const nestedProxy = shape({
	http: proxyHttpProfile,
	p2p: proxyP2pProfile,
});

const proxy: Validator = (v) => nestedProxy(v) || proxyHttpProfile(v);

const usenetProfile: Validator = shape({
	id: str(64),
	name: str(256),
	host: str(2048),
	port: scalar(16),
	securityMode: str(16),
	enabled: bool,
	priority: scalar(16),
	maxConnections: scalar(16),
	allowPlain: bool,
	deletedAt: nullable(scalar(32)),
	updatedAt: nullable(scalar(32)),
});

const usenetArchiveLimits: Validator = shape({
	maxEntries: scalar(32),
	maxExpandedBytes: scalar(32),
	maxEntryBytes: scalar(32),
	maxNestingDepth: scalar(16),
	maxCompressionRatio: scalar(32),
	freeSpaceReserveBytes: scalar(32),
	maxActiveSeconds: scalar(32),
});

export const SETTINGS_SCHEMA: Record<string, Record<string, Validator>> = {
	appearance: {
		theme: str(32),
		"font-family": str(32),
		"font-size": str(32),
		"hide-app-menu": bool,
		"tray-speedometer": bool,
		"show-progress-bar": bool,
		"task-list-style": str(16),
		"sidebar-collapsed": bool,
		"refresh-in-background": bool,
	},
	language: {
		locale: str(16),
	},
	network: {
		proxy,
		"all-proxy": proxyStr(2048),
		"no-proxy": str(4096),
		"p2p-proxy": proxyStr(2048),
		"p2p-no-proxy": str(4096),
		"p2p-udp-proxy": proxyStr(2048),
		"p2p-udp-no-proxy": str(4096),
	},
	tracker: {
		"auto-sync-tracker": bool,
		"tracker-source": strArr(64, 2048),
		"last-sync-tracker-time": scalar(32),
		"bt-tracker": str(65536),
	},
	directories: {
		"favorite-directories": strArr(128, 1024),
		"history-directories": strArr(64, 1024),
	},
	download: {
		"run-mode": scalar(16),
		"keep-seeding": bool,
		"new-task-show-downloading": bool,
		"auto-retry": bool,
		"auto-retry-interval": scalar(32),
		"auto-retry-max-attempts": scalar(32),
		"auto-retry-strategy": str(16),
		"no-confirm-before-delete-task": bool,
		"resume-all-when-app-launched": bool,
		"use-remote-file-time": bool,
		"keep-window-state": bool,
		"auto-hide-window": bool,
		"auto-file-renaming": bool,
		"connect-timeout": scalar(32),
		"file-allocation": str(16),
		"max-concurrent-downloads": scalar(32),
		"max-download-limit": scalar(32),
		"max-overall-download-limit": scalar(32),
		"max-overall-upload-limit": scalar(32),
		"bt-upload-rate-limit": scalar(32),
		"engine-mode": str(8),
		"max-worker-retries": scalar(32),
		"no-netrc": bool,
		out: str(1024),
		referer: str(4096),
		"remote-time": bool,
		"seed-ratio": scalar(32),
		"seed-time": scalar(32),
		split: scalar(32),
		"uri-selector": str(32),
		"send-auth-to-all-mirrors": bool,
		"user-agent": str(1024),
		"bt-create-subfolder": bool,
		// No longer synced by the client; still accepted so older clients can push this category
		continue: bool,
		"follow-torrent": scalar(16),
	},
	media: {
		"media-format": str(256),
		"youtube-format": str(256),
		"m3u8-output-format": str(16),
	},
	rss: {
		// No longer synced by the client; still accepted so older clients can push this category
		"rss-auto-update": bool,
		"rss-update-interval": scalar(32),
	},
	stats: {
		version: scalar(16),
		baselines: jsonObject(STATS_PART_BYTES),
		monthly: jsonObject(STATS_PART_BYTES),
		speed: jsonObject(STATS_PART_BYTES),
	},
	notifications: {
		"task-notification": bool,
		"completion-script-timeout-ms": scalar(32),
	},
	"low-speed": {
		"auto-detect-low-speed-tasks": bool,
		"low-speed-threshold": scalar(32),
		"lowest-speed-limit": scalar(32),
		"lowest-speed-limit-timeout": scalar(32),
	},
	system: {
		"open-at-login": bool,
		"prevent-sleep-while-downloading": bool,
		"purge-record-on-start": bool,
		"shutdown-when-complete": bool,
		"auto-check-update": bool,
		"last-check-update-time": scalar(32),
	},
	engine: {
		"external-engine-enabled": bool,
		"external-engine-host": str(256),
		"external-engine-port": scalar(32),
		"engine-overrides": flatRecord(64, 64, 2048, {
			rejectUrlCredentials: true,
		}),
		"rpc-listen-port": scalar(32),
		"pbh-enable": bool,
		"pbh-listen-port": scalar(32),
	},
	dns: {
		"doh-enable": bool,
		"doh-url": str(1024),
		"doh-bootstrap": str(1024),
		"doh-fallback": bool,
		"doh-provider": str(32),
	},
	protocols: {
		protocols: flatRecord(16, 32, 8),
	},
	logs: {
		"log-level": str(16),
	},
	bittorrent: {
		"bt-force-encryption": bool,
		"bt-load-saved-metadata": bool,
		"bt-save-metadata": bool,
		"bt-max-peers-per-torrent": scalar(32),
		"bt-max-outstanding-per-peer": scalar(32),
		"bt-max-connections": scalar(32),
		"bt-ban-corrupt-peers": bool,
		"bt-ban-corrupt-strikes": scalar(32),
		"bt-enable-upnp": bool,
		"bt-upnp-lease": scalar(32),
		"bt-enable-lsd": bool,
		"bt-encryption-policy": str(16),
		"bt-listen-v6": bool,
		"dht-listen-port": scalar(32),
		// No longer synced by the client; still accepted so older clients can push this category
		"bt-enable-lpd": bool,
		"bt-exclude-tracker": str(65536),
		"enable-dht": bool,
		"enable-dht6": bool,
		"enable-peer-exchange": bool,
	},
	ports: {
		"listen-port": scalar(32),
		"ed2k-port": scalar(32),
		"ed2k-enable-kad": bool,
		"ed2k-kad-port": scalar(32),
		"ed2k-enable-upload": bool,
	},
	ftp: {
		"ftp-user": str(256),
		"sftp-user": str(256),
	},
	usenet: {
		"usenet-profiles": arrayOf(128, usenetProfile),
		"usenet-archive-limits": usenetArchiveLimits,
		"usenet-cleanup-mode": str(32),
		"usenet-limits-adjusted": bool,
		"nzb-body-timeout": scalar(32),
	},
	"g2-gnutella": {
		"gift-enabled": bool,
		"gift-host": str(256),
		"gift-port": scalar(32),
		"ed2k-server": str(4096),
		// No longer synced by the client; still accepted so older clients can push this category
		"gnutella-cache": str(4096),
		"g2-cache": str(4096),
		"adc-hub": str(1024),
		"adc-nick": str(256),
	},
};

export const MISC_CATEGORY = "misc";

const MISC_SCALAR = scalar(8192);
const MISC_STR_ARR = strArr(512, 256);
const MISC_FLAT_RECORD = flatRecord(128, 64, 8192);

const miscValue: Validator = (v) =>
	v === null || MISC_SCALAR(v) || MISC_STR_ARR(v) || MISC_FLAT_RECORD(v);

function validateMiscWrite(data: Record<string, unknown>): string | null {
	let count = 0;
	for (const key in data) {
		if (!Object.hasOwn(data, key)) {
			continue;
		}
		count += 1;
		if (count > 256) {
			return "too many keys in misc category";
		}
		if (key.length > 64) {
			return `key "${key.slice(0, 64)}" is too long in misc category`;
		}
		if (isDisallowedDynamicKey(key)) {
			return `key "${key.slice(0, 64)}" is not allowed in misc category`;
		}
		if (!miscValue(data[key])) {
			return `invalid value for key "${key}" in misc category`;
		}
	}
	return null;
}

const STATS_FAST_SCHEMA: Record<string, Validator> = {
	version: scalar(16),
	baselines: isPlainObject,
	monthly: isPlainObject,
	speed: isPlainObject,
};

export function validateSettingsWrite(
	category: unknown,
	data: unknown,
	options?: { withinStatsBudget?: boolean },
): string | null {
	if (typeof category !== "string") {
		return "category must be a string";
	}
	if (!isPlainObject(data)) {
		return "data must be an object";
	}
	if (category === MISC_CATEGORY) {
		return validateMiscWrite(data);
	}
	if (!Object.hasOwn(SETTINGS_SCHEMA, category)) {
		return `unknown settings category "${category.slice(0, 64)}"`;
	}
	const keySchema =
		category === "stats" && options?.withinStatsBudget
			? STATS_FAST_SCHEMA
			: SETTINGS_SCHEMA[category];
	for (const key in data) {
		if (!Object.hasOwn(data, key)) {
			continue;
		}
		if (PROTO_KEYS.has(key) || !Object.hasOwn(keySchema, key)) {
			return `key "${key.slice(0, 64)}" is not allowed in category "${category}"`;
		}
		if (!keySchema[key](data[key])) {
			return `invalid value type for key "${key}" in category "${category}"`;
		}
	}
	return null;
}
