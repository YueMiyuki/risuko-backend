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
