import assert from "node:assert/strict";
import test from "node:test";
import {
	SETTINGS_SCHEMA,
	validateSettingsWrite,
} from "../src/settingsSchema.ts";

test("accepts a valid download category payload", () => {
	assert.equal(
		validateSettingsWrite("download", {
			dir: "/home/user/Downloads",
			"auto-file-renaming": true,
			"max-overall-download-limit": "5M",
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
			"p2p-udp-proxy": "socks5h://127.0.0.1:1081",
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

test("accepts an empty data object", () => {
	assert.equal(validateSettingsWrite("appearance", {}), null);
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
		validateSettingsWrite("download", { dir: "x".repeat(2000) }),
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

test("usenet accepts non-secret provider metadata and archive defaults", () => {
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
				},
			],
			"usenet-archive-limits": {
				maxEntries: 500000,
				maxExpandedBytes: 2147483648,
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

test("accepts all newly synced protocol preference keys", () => {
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
			"pbh-rpc-secret": "token",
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

test("task routing rules enforce the rule shape", () => {
	assert.equal(
		validateSettingsWrite("task-routing", {
			"task-routing-rules": [
				{
					id: "a",
					label: "ISO",
					pattern: "*.iso",
					dir: "/data",
					enabled: true,
				},
			],
		}),
		null,
	);
	assert.match(
		validateSettingsWrite("task-routing", {
			"task-routing-rules": [{ id: "a", payload: { nested: true } }],
		}),
		/invalid value type/,
	);
});

test("saved credentials must be flat scalar objects", () => {
	assert.equal(
		validateSettingsWrite("credentials", {
			"saved-credentials": [
				{ id: "c1", host: "ftp.example.com", ftpUser: "u", createdAt: 1 },
			],
		}),
		null,
	);
	assert.match(
		validateSettingsWrite("credentials", {
			"saved-credentials": [{ id: "c1", blob: { nested: "storage" } }],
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

test("stats category accepts the exported stats store shape", () => {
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
});

test("every category has at least one key", () => {
	for (const [category, keys] of Object.entries(SETTINGS_SCHEMA)) {
		assert.ok(Object.keys(keys).length > 0, `empty category ${category}`);
	}
});

test("misc catch-all accepts arbitrary bounded keys (incl. new settings)", () => {
	assert.equal(
		validateSettingsWrite("misc", {
			"clipboard-watch": true,
			"clipboard-watch-extensions": ["zip", "iso", "torrent"],
			"clipboard-watch-notice-seen": true,
			"legal-accepted": false,
			"some-future-setting": "value",
			"a-future-number": 42,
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
