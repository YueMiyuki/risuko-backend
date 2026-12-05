import assert from "node:assert/strict";
import test from "node:test";
import { ipRateKey } from "../src/ip.ts";

test("ipv4 addresses are their own rate key", () => {
	assert.equal(ipRateKey("203.0.113.9"), "203.0.113.9");
});

test("ipv6 addresses share a rate key across their /64", () => {
	const key = "2001:db8:0:1::/64";
	assert.equal(ipRateKey("2001:db8:0:1:aaaa:bbbb:cccc:dddd"), key);
	assert.equal(ipRateKey("2001:DB8:0000:0001::1"), key);
	assert.equal(ipRateKey("2001:db8:0:1::"), key);
	assert.notEqual(ipRateKey("2001:db8:0:2::1"), key);
	assert.equal(ipRateKey("2001:db8::1"), "2001:db8:0:0::/64");
	assert.equal(ipRateKey("::1"), "0:0:0:0::/64");
});

test("ipv4-mapped ipv6 addresses normalize to their ipv4 rate key", () => {
	assert.equal(ipRateKey("::ffff:203.0.113.9"), "203.0.113.9");
	assert.equal(ipRateKey("::FFFF:203.0.113.9"), "203.0.113.9");
	assert.equal(ipRateKey("::ffff:cb00:7109"), "203.0.113.9");
	assert.equal(ipRateKey("0:0:0:0:0:ffff:203.0.113.9"), "203.0.113.9");
	assert.notEqual(
		ipRateKey("::ffff:203.0.113.9"),
		ipRateKey("::ffff:198.51.100.1"),
	);
	assert.notEqual(ipRateKey("::ffff:203.0.113.9"), ipRateKey("::1"));
});

test("nat64 addresses key per embedded ipv4 address", () => {
	assert.equal(ipRateKey("64:ff9b::203.0.113.9"), "64:ff9b::203.0.113.9");
	assert.equal(ipRateKey("64:ff9b::cb00:7109"), "64:ff9b::203.0.113.9");
	assert.notEqual(
		ipRateKey("64:ff9b::203.0.113.9"),
		ipRateKey("64:ff9b::198.51.100.1"),
	);
});
