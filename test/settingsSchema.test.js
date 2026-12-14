import assert from "node:assert/strict";
import test from "node:test";
import {
	SETTINGS_SCHEMA,
	STATS_PART_BYTES,
	validateSettingsWrite,
} from "../src/settingsSchema.ts";

test("accepts a valid download category payload including v1.4.0 keys", () => {
	assert.equal(
		validateSettingsWrite("download", {
			"auto-file-renaming": true,
			"max-overall-download-limit": "5M",
			"auto-retry-max-attempts": 5,
			"bt-upload-rate-limit": "2M",
			"send-auth-to-all-mirrors": false,
			split: 8,
			continue: "true",
		}),
		null,
	);
});

test("accepts the nested HTTP and P2P proxy preference used by the desktop client", () => {
	assert.equal(
		validateSettingsWrite("network", {
			proxy: {
				http: {
					enable: true,
					server: "http://127.0.0.1:8080",
					bypass: "localhost,127.0.0.1",
					scope: ["download", "update-app", "update-trackers"],
				},
				p2p: {
					enable: true,
					server: "socks5h://127.0.0.1:1080",
					bypass: "localhost",
					udp: {
						server: "socks5h://127.0.0.1:1081",
						bypass: "10.0.0.0/8",
					},
				},
			},
			"all-proxy": "http://127.0.0.1:8080",
			"no-proxy": "localhost,127.0.0.1",
			"p2p-proxy": "socks5h://127.0.0.1:1080",
			"p2p-no-proxy": "localhost",
			"p2p-udp-proxy": "socks5h://[::1]:1081",
			"p2p-udp-no-proxy": "10.0.0.0/8",
		}),
		null,
	);
});

test("accepts the structured proxy preference used by the desktop client", () => {
	assert.equal(
		validateSettingsWrite("network", {
			proxy: {
				enable: true,
				server: "http://127.0.0.1:8080",
				bypass: "localhost,127.0.0.1",
				scope: ["download", "tracker"],
			},
		}),
		null,
	);
});

test("rejects proxy URLs containing embedded credentials", () => {
	assert.match(
		validateSettingsWrite("network", {
			"all-proxy": "http://alice:s3cret@proxy.example:8080",
		}),
		/invalid value type/,
	);
	assert.match(
		validateSettingsWrite("network", {
			"p2p-proxy": "socks5h://user@proxy.example:1080",
		}),
		/invalid value type/,
	);
	assert.match(
		validateSettingsWrite("network", {
			"p2p-udp-proxy": "user:pass@127.0.0.1:1081",
		}),
		/invalid value type/,
	);
	assert.match(
		validateSettingsWrite("network", {
			proxy: {
				enable: true,
				server: "http://alice:s3cret@127.0.0.1:8080",
			},
		}),
		/invalid value type/,
	);
	assert.match(
		validateSettingsWrite("network", {
			proxy: {
				http: { enable: true, server: "http://alice:s3cret@127.0.0.1:8080" },
			},
		}),
		/invalid value type/,
	);
	assert.match(
		validateSettingsWrite("network", {
			proxy: {
				p2p: {
					enable: true,
					server: "socks5h://127.0.0.1:1080",
					udp: { server: "socks5h://bob:pw@127.0.0.1:1081" },
				},
			},
		}),
		/invalid value type/,
	);
	assert.equal(validateSettingsWrite("network", { "all-proxy": "" }), null);
});

test("accepts an empty data object", () => {
	assert.equal(validateSettingsWrite("appearance", {}), null);
});

test("appearance accepts refresh-in-background boolean and rejects invalid types", () => {
	assert.equal(
		validateSettingsWrite("appearance", { "refresh-in-background": true }),
		null,
	);
	assert.equal(
		validateSettingsWrite("appearance", { "refresh-in-background": false }),
		null,
	);
	assert.match(
		validateSettingsWrite("appearance", { "refresh-in-background": "yes" }),
		/invalid value type/,
	);
});

test("rejects an unknown category", () => {
	assert.match(validateSettingsWrite("warez-stash", {}), /unknown/);
});

test("rejects a non-string category", () => {
	assert.match(validateSettingsWrite(42, {}), /string/);
});

test("rejects non-object data", () => {
	assert.match(validateSettingsWrite("download", "blob"), /object/);
	assert.match(validateSettingsWrite("download", ["a"]), /object/);
	assert.match(validateSettingsWrite("download", null), /object/);
});

test("rejects keys outside the category whitelist", () => {
	assert.match(
		validateSettingsWrite("download", { "my-movie-collection": "..." }),
		/not allowed/,
	);
	assert.match(
		validateSettingsWrite("download", { "no-proxy": "localhost" }),
		/not allowed/,
	);
	assert.match(
		validateSettingsWrite("appearance", { dir: "/tmp" }),
		/not allowed/,
	);
});

test("rejects wrong value types", () => {
	assert.match(
		validateSettingsWrite("download", { "auto-file-renaming": { evil: 1 } }),
		/invalid value type/,
	);
	assert.match(
		validateSettingsWrite("download", { split: [1, 2, 3] }),
		/invalid value type/,
	);
});

test("rejects oversized strings", () => {
	assert.match(
		validateSettingsWrite("download", { out: "x".repeat(2000) }),
		/invalid value type/,
	);
});

test("scalar options accept the string forms the app emits", () => {
	assert.equal(
		validateSettingsWrite("download", {
			"run-mode": "0",
			"seed-ratio": 1.5,
			"follow-torrent": "mem",
		}),
		null,
	);
});

test("directories allows up to 128 favorite directories", () => {
	assert.equal(
		validateSettingsWrite("directories", {
			"favorite-directories": Array.from({ length: 64 }, (_, i) => `/dir/${i}`),
		}),
		null,
	);
	assert.equal(
		validateSettingsWrite("directories", {
			"favorite-directories": Array.from(
				{ length: 128 },
				(_, i) => `/dir/${i}`,
			),
		}),
		null,
	);
	assert.match(
		validateSettingsWrite("directories", {
			"favorite-directories": Array.from(
				{ length: 129 },
				(_, i) => `/dir/${i}`,
			),
		}),
		/invalid value type/,
	);
});

test("bittorrent accepts the corrupt-peer ban preferences", () => {
	assert.equal(
		validateSettingsWrite("bittorrent", {
			"bt-ban-corrupt-peers": true,
			"bt-ban-corrupt-strikes": 3,
			"bt-max-outstanding-per-peer": 500,
			"bt-max-connections": 400,
			"dht-listen-port": 26701,
		}),
		null,
	);
	assert.match(
		validateSettingsWrite("bittorrent", { "bt-ban-corrupt-strikes": [3] }),
		/invalid value type/,
	);
});

test("categories still accept keys older clients sync", () => {
	assert.equal(
		validateSettingsWrite("bittorrent", {
			"bt-exclude-tracker": "udp://bad.example/announce",
			"enable-dht": true,
			"enable-dht6": false,
			"enable-peer-exchange": true,
			"bt-enable-lpd": true,
			"bt-load-saved-metadata": true,
		}),
		null,
	);
	assert.equal(
		validateSettingsWrite("download", {
			continue: true,
			"follow-torrent": "mem",
		}),
		null,
	);
	assert.equal(
		validateSettingsWrite("rss", {
			"rss-auto-update": true,
			"rss-update-interval": 3600,
		}),
		null,
	);
	assert.equal(
		validateSettingsWrite("g2-gnutella", {
			"gnutella-cache": "",
			"g2-cache": "",
			"adc-hub": "",
			"adc-nick": "",
		}),
		null,
	);
});

test("usenet accepts non-secret provider metadata, nullable timestamps, and archive defaults", () => {
	assert.equal(
		validateSettingsWrite("usenet", {
			"usenet-profiles": [
				{
					id: "provider-main",
					name: "Main",
					host: "news.example.com",
					port: 563,
					securityMode: "implicit-tls",
					enabled: true,
					priority: 0,
					maxConnections: 8,
					allowPlain: false,
					deletedAt: null,
					updatedAt: null,
				},
			],
			"usenet-archive-limits": {
				maxEntries: 500000,
				maxExpandedBytes: 2147483648,
				maxEntryBytes: 1073741824,
				maxNestingDepth: 4,
				maxCompressionRatio: 100,
				freeSpaceReserveBytes: 536870912,
				maxActiveSeconds: 600,
			},
			"usenet-cleanup-mode": "keep-all",
		}),
		null,
	);
	assert.match(
		validateSettingsWrite("usenet", {
			"usenet-profiles": [{ id: "provider-main", password: "must-not-sync" }],
		}),
		/invalid value type/,
	);
});

test("accepts all newly synced non-secret protocol preference keys", () => {
	assert.equal(
		validateSettingsWrite("ports", {
			"ed2k-enable-kad": false,
			"ed2k-kad-port": 4672,
		}),
		null,
	);
	assert.equal(
		validateSettingsWrite("usenet", { "nzb-body-timeout": 30 }),
		null,
	);
	assert.equal(
		validateSettingsWrite("engine", {
			"pbh-enable": true,
			"pbh-listen-port": 16801,
		}),
		null,
	);
});

test("rejects plaintext secrets, retired credentials, and device-local or RCE keys", () => {
	const rejected = [
		["network", { cookie: "session=abc" }],
		["download", { header: "Authorization: Bearer x" }],
		["download", { dir: "/home/user/Downloads" }],
		["download", { "netrc-path": "/home/user/.netrc" }],
		["download", { "load-cookies": "/home/user/cookies.txt" }],
		["directories", { "file-category-dirs": { video: "/v" } }],
		["notifications", { "completion-script-enabled": true }],
		["notifications", { "completion-script-command": "/bin/sh" }],
		["notifications", { "completion-script-args": "-c evil" }],
		["engine", { "rpc-secret": "s" }],
		["engine", { "pbh-rpc-secret": "s" }],
		["engine", { "external-engine-secret": "s" }],
		["logs", { "log-dir-override": "/var/log" }],
		["ftp", { "ftp-passwd": "pw" }],
		["ftp", { "sftp-passwd": "pw" }],
		["ftp", { "sftp-private-key": "-----BEGIN" }],
		["ftp", { "sftp-private-key-passphrase": "pw" }],
	];
	for (const [category, data] of rejected) {
		assert.match(
			validateSettingsWrite(category, data),
			/not allowed/,
			`${category}:${Object.keys(data)[0]}`,
		);
	}
	assert.match(
		validateSettingsWrite("credentials", {
			"saved-credentials": [{ id: "c1", host: "ftp.example.com" }],
		}),
		/unknown settings category/,
	);
	assert.match(
		validateSettingsWrite("task-routing", {
			"task-routing-rules": [{ id: "a", dir: "/data" }],
		}),
		/unknown settings category/,
	);
	assert.equal(
		validateSettingsWrite("ftp", { "ftp-user": "alice", "sftp-user": "bob" }),
		null,
	);
	assert.equal(
		validateSettingsWrite("notifications", {
			"task-notification": true,
			"completion-script-timeout-ms": 5000,
		}),
		null,
	);
});

test("proxy object rejects unknown fields and bad shapes", () => {
	assert.equal(
		validateSettingsWrite("network", {
			proxy: {
				enable: true,
				server: "http://127.0.0.1:8080",
				scope: ["download"],
			},
		}),
		null,
	);
	assert.match(
		validateSettingsWrite("network", { proxy: { smuggled: "data" } }),
		/invalid value type/,
	);
	assert.match(
		validateSettingsWrite("network", { proxy: "not-an-object" }),
		/invalid value type/,
	);
	assert.match(
		validateSettingsWrite("network", {
			proxy: {
				http: { enable: true, server: "http://127.0.0.1:8080" },
				p2p: { enable: true, extra: "nope" },
			},
		}),
		/invalid value type/,
	);
});

test("protocols is a flat record", () => {
	assert.equal(
		validateSettingsWrite("protocols", {
			protocols: { magnet: true, thunder: "false" },
		}),
		null,
	);
	assert.match(
		validateSettingsWrite("protocols", {
			protocols: { magnet: { deep: true } },
		}),
		/invalid value type/,
	);
});

test("stats category accepts the exported stats store shape and checks UTF-8 byte budget", () => {
	assert.equal(
		validateSettingsWrite("stats", {
			version: 1,
			baselines: {
				abc: { completedLength: 10, kind: "http" },
			},
			monthly: {
				"2026-07": { http: 10 },
			},
			speed: {
				1783200000: {
					month: "2026-07",
					protocols: {
						http: {
							downloadSum: 100,
							uploadSum: 0,
							samples: 1,
							receivedBytes: 10,
						},
					},
				},
			},
		}),
		null,
	);
	assert.match(
		validateSettingsWrite("stats", { surprise: true }),
		/not allowed/,
	);
	// Each CJK char is 1 UTF-16 code unit but 3 UTF-8 bytes
	const cjkCount = Math.floor(STATS_PART_BYTES / 2);
	assert.ok(cjkCount < STATS_PART_BYTES);
	assert.match(
		validateSettingsWrite("stats", {
			monthly: { text: "中".repeat(cjkCount) },
		}),
		/invalid value type/,
	);
});

test("every category has at least one key", () => {
	for (const [category, keys] of Object.entries(SETTINGS_SCHEMA)) {
		assert.ok(Object.keys(keys).length > 0, `empty category ${category}`);
	}
});

test("misc catch-all accepts arbitrary bounded non-secret keys", () => {
	assert.equal(
		validateSettingsWrite("misc", {
			"clipboard-watch": true,
			"clipboard-watch-extensions": ["zip", "iso", "torrent"],
			"some-future-setting": "value",
			"a-future-number": 42,
		}),
		null,
	);
});

test("misc and engine-overrides reject prototype, secret, and device-local keys", () => {
	const blockedKeys = [
		"__proto__",
		"constructor",
		"prototype",
		"my-passwd",
		"user-password",
		"key-passphrase",
		"api-secret",
		"auth-token",
		"session-cookie",
		"ssh-private-key",
		"authorization",
		"header",
		"custom-header",
		"risuko-completion-script-command",
		"risuko-completion-script-enabled",
		"rpc-allow-any-dir",
		"rpc-host",
		"usenet-profiles",
		"upload-sink-id",
		"risuko-seed-in-place",
		"risuko-rpc-untrusted",
		"cloud-sync-token",
		"cloud-sync-auto",
		"legal-accepted",
		"clipboard-watch-notice-seen",
		"default-client-off",
		"dir",
		"log-dir-override",
	];
	for (const key of blockedKeys) {
		const miscPayload = JSON.parse(`{"${key}": "x"}`);
		assert.match(
			validateSettingsWrite("misc", miscPayload),
			/not allowed/,
			`misc should reject ${key}`,
		);
		const overridePayload = JSON.parse(`{"engine-overrides":{"${key}":"x"}}`);
		assert.match(
			validateSettingsWrite("engine", overridePayload),
			/invalid value type/,
			`engine-overrides should reject ${key}`,
		);
	}
	assert.match(
		validateSettingsWrite("engine", {
			"engine-overrides": {
				"http-proxy": "http://alice:secret@proxy.example:8080",
			},
		}),
		/invalid value type/,
	);
	assert.equal(
		validateSettingsWrite("engine", {
			"engine-overrides": {
				"max-connection-per-server": 8,
				"http-proxy": "http://127.0.0.1:8080",
			},
		}),
		null,
	);
});

test("misc rejects malformed or oversized entries", () => {
	assert.match(
		validateSettingsWrite("misc", { k: { nested: { too: "deep" } } }),
		/invalid value/,
	);
	assert.match(
		validateSettingsWrite("misc", { ["x".repeat(65)]: 1 }),
		/too long/,
	);
});

test("ports accepts every key the client syncs", () => {
	assert.equal(
		validateSettingsWrite("ports", {
			"listen-port": 21301,
			"ed2k-port": 4662,
			"ed2k-enable-kad": true,
			"ed2k-kad-port": 4672,
			"ed2k-enable-upload": true,
		}),
		null,
	);
});

test("inherited object members are not treated as categories or keys", () => {
	assert.match(
		validateSettingsWrite("constructor", { keys: 1 }),
		/unknown settings category/,
	);
	assert.match(
		validateSettingsWrite("hasOwnProperty", { length: 1 }),
		/unknown settings category/,
	);
	assert.match(
		validateSettingsWrite("appearance", { constructor: { a: 1 } }),
		/not allowed in category/,
	);
	assert.match(
		validateSettingsWrite("network", { proxy: { toString: "x" } }),
		/invalid value type/,
	);
});
