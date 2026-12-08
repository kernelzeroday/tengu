import assert from "node:assert/strict";
import test from "node:test";
import { extractTargetFromArgs } from "../src/orchestrator.ts";

test("extractTargetFromArgs extracts flat URL/target/domain fields", () => {
	assert.equal(extractTargetFromArgs({ url: "https://example.com/" }), "https://example.com/");
	assert.equal(extractTargetFromArgs({ target: "10.0.0.5" }), "10.0.0.5");
	assert.equal(extractTargetFromArgs({ domain: "example.com" }), "example.com");
	assert.equal(extractTargetFromArgs({ urls: ["https://a.com/", "https://b.com/"] }), "https://a.com/");
	assert.equal(extractTargetFromArgs({ targets: ["10.0.0.5"] }), "10.0.0.5");
});

test("extractTargetFromArgs extracts nested RHOSTS/RHOST from Metasploit options", () => {
	assert.equal(
		extractTargetFromArgs({ type: "auxiliary", name: "scanner/smb/smb_ms17_010", options: { RHOSTS: "10.0.0.10", RPORT: 445 } }),
		"10.0.0.10",
	);
	assert.equal(
		extractTargetFromArgs({ type: "exploit", name: "x", options: { RHOST: "192.0.2.42" } }),
		"192.0.2.42",
	);
	assert.equal(
		extractTargetFromArgs({ options: { RHOSTS: ["10.0.0.1", "10.0.0.2"] } }),
		"10.0.0.1",
	);
});

test("extractTargetFromArgs handles nested options/datastore/module_options/arguments parents", () => {
	assert.equal(extractTargetFromArgs({ options: { RHOSTS: "10.0.0.9" } }), "10.0.0.9");
	assert.equal(extractTargetFromArgs({ datastore: { RHOST: "192.0.2.9" } }), "192.0.2.9");
	assert.equal(extractTargetFromArgs({ module_options: { RHOSTS: "203.0.113.7" } }), "203.0.113.7");
	assert.equal(extractTargetFromArgs({ arguments: { RHOSTS: "198.51.100.3" } }), "198.51.100.3");
});

test("extractTargetFromArgs falls back to any RHOST-like key in nested options", () => {
	assert.equal(extractTargetFromArgs({ options: { RHOSTS: "10.9.9.9" } }), "10.9.9.9");
	assert.equal(extractTargetFromArgs({ options: { RHOSTNAME: "10.9.9.9" } }), "10.9.9.9");
});

test("extractTargetFromArgs returns undefined for missing/unprobeable shapes", () => {
	assert.equal(extractTargetFromArgs(null), undefined);
	assert.equal(extractTargetFromArgs("https://example.com/"), undefined);
	assert.equal(extractTargetFromArgs({}), undefined);
	assert.equal(extractTargetFromArgs({ options: null }), undefined);
	assert.equal(extractTargetFromArgs({ options: { RPORT: 445 } }), undefined);
});
