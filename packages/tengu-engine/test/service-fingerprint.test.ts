import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { SqliteTenguStore } from "@tengu/store";
import {
	buildServiceFingerprints,
	listServiceFingerprints,
	lookupServiceFingerprint,
	persistServiceFingerprints,
} from "../src/index.ts";

test("buildServiceFingerprints normalizes product/version, builds reusable Shodan queries, and emits neutral nucleiHints", () => {
	const fps = buildServiceFingerprints([
		{
			host: "https://App.Example.Test:443/login",
			port: 443,
			serverHeader: "nginx/1.24.0",
			techHeaders: ["PHP:8.2.1", "WordPress"],
			title: "Login",
		},
		{
			host: "203.0.113.10",
			port: 22,
			banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2",
		},
		{
			host: "legacy.example.test",
			port: 8080,
			serverHeader: "Apache/2.4.57 (Ubuntu)",
		},
		{
			host: "mystery.example.test",
			port: 9999,
			shodan: { available: true, org: "Example Cloud", asn: "AS64500", ports: [9999] },
		},
	]);

	assert.equal(fps.length, 4);

	const web = fps[0]!;
	assert.equal(web.host, "app.example.test");
	assert.equal(web.port, 443);
	assert.equal(web.protocol, "https");
	assert.equal(web.product, "nginx");
	assert.equal(web.version, "1.24.0");
	assert.equal(web.fingerprint, "nginx/1.24.0");
	assert.equal(web.shodanQuery, "product:nginx version:1.24.0 port:443");
	assert.ok(web.nucleiHints.includes("nginx"));
	assert.ok(web.nucleiHints.includes("tech:nginx"));
	assert.ok(web.nucleiHints.includes("php"));
	assert.ok(web.nucleiHints.includes("wordpress"));
	assert.equal(web.nucleiHints.some((h) => /^cve-/i.test(h)), false);

	const ssh = fps[1]!;
	assert.equal(ssh.host, "203.0.113.10");
	assert.equal(ssh.port, 22);
	assert.equal(ssh.protocol, "ssh");
	assert.equal(ssh.product, "openssh");
	assert.equal(ssh.version, "9.2p1");
	assert.equal(ssh.fingerprint, "openssh/9.2p1");
	assert.equal(ssh.shodanQuery, "product:openssh version:9.2p1 port:22");
	assert.ok(ssh.nucleiHints.includes("openssh"));

	const apache = fps[2]!;
	assert.equal(apache.product, "apache");
	assert.equal(apache.version, "2.4.57");
	assert.equal(apache.fingerprint, "apache/2.4.57");

	const unknown = fps[3]!;
	assert.equal(unknown.protocol, "tcp");
	assert.equal(unknown.fingerprint, "tcp:9999");
	assert.equal(unknown.shodanQuery, "hostname:mystery.example.test port:9999 asn:AS64500");
	assert.deepEqual(unknown.nucleiHints, ["generic"]);
});

test("buildServiceFingerprints stays neutral on honeypot-like banners and does not add honeypotLikely", () => {
	const [fp] = buildServiceFingerprints([
		{
			host: "decoy.example.test",
			port: 22,
			banner: "SSH-2.0-Cowrie_2.5.0",
		},
	]);
	assert.ok(fp);
	assert.equal(fp.fingerprint, "cowrie/2.5.0");
	assert.equal("honeypotLikely" in fp, false);
});

test("persistServiceFingerprints reuses facts/assets without duplicates and lookupServiceFingerprint retrieves them", () => {
	const dir = mkdtempSync(join(tmpdir(), "tengu-svcfp-"));
	try {
		const store = new SqliteTenguStore(join(dir, "tengu.db"));
		const task = store.createTask({ name: "Service Fingerprint Persistence" });
		store.upsertAssets([
			{
				taskId: task.id,
				kind: "site",
				value: "https://svc.example.test",
				metadata: { statusCode: 200 },
			},
		]);

		const fps = buildServiceFingerprints([
			{
				host: "svc.example.test",
				port: 443,
				serverHeader: "nginx/1.24.0",
				techHeaders: { "x-powered-by": "Express" },
			},
			{
				host: "svc.example.test",
				port: 22,
				banner: "SSH-2.0-OpenSSH_9.2p1",
			},
		]);

		const first = persistServiceFingerprints(store, task.id, fps);
		assert.equal(first.factNodeIds.length, 2);
		assert.equal(first.updatedAssetIds.length, 1);

		// Second call with identical fingerprints does not duplicate facts
		const second = persistServiceFingerprints(store, task.id, fps);
		assert.equal(second.factNodeIds.length, 0);

		// Stateless lookup returns null when store/taskId omitted
		assert.equal(lookupServiceFingerprint(undefined, undefined, "svc.example.test", 443), null);

		const webFp = lookupServiceFingerprint(store, task.id, "https://svc.example.test/api", 443);
		assert.ok(webFp);
		assert.equal(webFp.fingerprint, "nginx/1.24.0");
		assert.ok(webFp.tech?.includes("express"));

		const sshFp = lookupServiceFingerprint(store, task.id, "svc.example.test", 22);
		assert.equal(sshFp?.fingerprint, "openssh/9.2p1");

		const all = listServiceFingerprints(store, task.id, "svc.example.test");
		assert.equal(all.length, 2);

		// Existing asset metadata preserved alongside serviceFingerprints
		const asset = store.listAssets({ taskId: task.id })[0]!;
		assert.equal(asset.metadata.statusCode, 200);
		assert.ok(asset.metadata.serviceFingerprints);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});
