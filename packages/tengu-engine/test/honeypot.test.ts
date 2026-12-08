import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
	EvidenceStore,
	extractHostFromTarget,
	gatherHoneypotObservation,
	type HoneypotObservation,
	JobManager,
	ListenerManager,
	parseShodanHostOutput,
	ScriptWorkspace,
	VulnIntelService,
} from "@tengu/ops";
import { SqliteTenguStore } from "@tengu/store";
import {
	assessHoneypotObservation,
	buildHoneypotNudges,
	buildHoneypotPromptBlock,
	buildPlannerPrompt,
	buildServiceFingerprints,
	buildWorkerPrompt,
	computeDeterministicScorecard,
	extractHoneypotTokens,
	HoneypotAssessmentManager,
	lookupServiceFingerprint,
	parseHoneypotLlmJson,
	persistServiceFingerprints,
	propagateHoneypotAssessment,
	TenguToolSet,
} from "../src/index.ts";

function makeObs(overrides: Partial<HoneypotObservation> = {}): HoneypotObservation {
	return {
		host: "203.0.113.10",
		resolvedIp: "203.0.113.10",
		ports: [80, 443],
		portBreadth: { openCount: 2, sampleSize: 20, ratio: 0.1 },
		staticReply: { identicalBodies: 0, totalVariants: 3, statuses: [200, 404, 404] },
		serviceCoherence: ["HTTP 200 on http://203.0.113.10 (server: nginx)"],
		coherenceMismatches: 0,
		banners: [{ port: 80, banner: "HTTP Server: nginx", productHint: "nginx" }],
		httpBodies: ["<html><body>Welcome</body></html>"],
		iocKeywords: [],
		shodan: {
			available: true,
			ip: "203.0.113.10",
			ports: [80, 443],
			openPorts: 2,
			org: "Example Hosting",
			asn: "AS64500",
			country: "US",
			hostnames: ["app.example.test"],
		},
		fetchErrors: [],
		missingSignals: [],
		fetchedAt: new Date().toISOString(),
		...overrides,
	};
}

test("extractHostFromTarget and parseShodanHostOutput normalize inputs cleanly", () => {
	assert.equal(extractHostFromTarget("https://App.Example.Test:8443/login"), "app.example.test");
	assert.equal(extractHostFromTarget("203.0.113.5:8080"), "203.0.113.5");
	assert.equal(extractHostFromTarget("10.0.0.0/24"), null);
	assert.equal(extractHostFromTarget(""), null);

	const shodanSample = [
		"203.0.113.99",
		"Hostnames: decoy.example.net",
		"Country: China",
		"Organization: Example Cloud Ltd",
		"ASN: AS45102",
		"Number of open ports: 16",
		"Ports:",
		"  22/tcp OpenSSH",
		"  80/tcp nginx",
		"  HTTP title: Welcome to Cowrie",
	].join("\n");
	const parsed = parseShodanHostOutput(shodanSample, [8080], [], "203.0.113.99");
	assert.equal(parsed.available, true);
	assert.equal(parsed.org, "Example Cloud Ltd");
	assert.equal(parsed.asn, "AS45102");
	assert.equal(parsed.country, "China");
	assert.equal(parsed.openPorts, 16);
	assert.ok(parsed.ports.includes(22));
	assert.ok(parsed.ports.includes(80));
	assert.ok(parsed.ports.includes(8080));
	assert.equal(parsed.httpTitle, "Welcome to Cowrie");
});

test("deterministic scorecard grades clear, suspicious, likely-honeypot, and unknown honestly", () => {
	const clear = computeDeterministicScorecard(makeObs());
	assert.equal(clear.verdict, "clear");
	assert.equal(clear.source, "deterministic-fallback");
	assert.ok(clear.score < 0.4);
	assert.ok(clear.confidence >= 0.8);

	const likely = computeDeterministicScorecard(
		makeObs({
			host: "203.0.113.42",
			ports: [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443],
			portBreadth: { openCount: 16, sampleSize: 20, ratio: 0.8 },
			staticReply: { identicalBodies: 3, totalVariants: 3, statuses: [200, 200, 200] },
			coherenceMismatches: 2,
			serviceCoherence: [
				"Non-existent path returned HTTP 200 with byte-identical body to /",
				"port 22 expected SSH banner but returned: <html>bait</html>",
			],
			iocKeywords: ["cowrie"],
			shodan: {
				available: true,
				ip: "203.0.113.42",
				ports: [21, 22, 23, 25, 80, 443, 8080],
				openPorts: 18,
				org: "Deceptive Cloud",
				asn: "AS45102",
				country: "CN",
				hostnames: [],
			},
		}),
	);
	assert.equal(likely.verdict, "likely-honeypot");
	assert.ok(likely.score >= 0.7);
	assert.ok(likely.confidence >= 0.8);
	assert.ok(likely.routeGuidance.length > 0);
	assert.ok(likely.networkContext?.includes("AS45102"));

	const unknown = computeDeterministicScorecard(
		makeObs({
			ports: [],
			portBreadth: { openCount: 0, sampleSize: 0, ratio: 0 },
			staticReply: { identicalBodies: 0, totalVariants: 0, statuses: [] },
			serviceCoherence: [],
			banners: [],
			httpBodies: [],
			shodan: { available: false, ports: [], openPorts: 0, hostnames: [] },
			missingSignals: ["shodan", "naabu", "http"],
		}),
	);
	assert.equal(unknown.verdict, "unknown");
	assert.equal(unknown.confidence, 0);
	assert.deepEqual(unknown.missingSignals, ["shodan", "naabu", "http"]);
});

test("gatherHoneypotObservation fails open on missing Shodan and records missing signals", async () => {
	const obs = await gatherHoneypotObservation("https://bait.example.test", {
		budgetMs: 5_000,
		deps: {
			resolveDns: async () => "203.0.113.77",
			shodanHost: async () => ({
				ok: false,
				action: "host",
				target: "203.0.113.77",
				stdout: "",
				stderr: "shodan CLI not configured",
				exitCode: 1,
				discoveredPorts: [],
				discoveredHostnames: [],
			}),
			naabuTopPorts: async () => ({
				available: true,
				ports: [22, 80, 443, 8080, 8443, 21, 25, 110, 143, 3306],
			}),
			httpFetch: async () => ({
				status: 200,
				headers: { server: "BaitServer/1.0" },
				body: "<html><body>Static decoy landing page content 12345</body></html>",
			}),
			grabBanner: async (_h, port) => (port === 22 ? "<html>not ssh</html>" : ""),
			tlsxProbe: async () => ({ available: false }),
		},
	});

	assert.equal(obs.host, "bait.example.test");
	assert.equal(obs.shodan.available, false);
	assert.ok(obs.missingSignals.includes("shodan"));
	assert.equal(obs.staticReply.identicalBodies, 3);
	assert.ok(obs.coherenceMismatches >= 2);

	const score = computeDeterministicScorecard(obs);
	assert.equal(score.verdict, "likely-honeypot");
	assert.ok(score.missingSignals?.includes("shodan"));
});

test("LLM pass parses fenced JSON and falls back cleanly on error or invalid JSON", async () => {
	const obs = makeObs({
		portBreadth: { openCount: 10, sampleSize: 20, ratio: 0.5 },
		staticReply: { identicalBodies: 2, totalVariants: 3, statuses: [200, 200, 404] },
	});
	const baseline = computeDeterministicScorecard(obs);

	const parsed = parseHoneypotLlmJson(
		'```json\n{"score":0.78,"confidence":0.85,"verdict":"likely-honeypot","network_context":"AS45102 external gateway","evidence":["10/20 ports open with static HTTP replies"],"route_guidance":["Prefer alternate egress before trusting banners"],"suggested_actions":["Verify independently"]}\n```',
		obs,
		baseline,
	);
	assert.ok(parsed);
	assert.equal(parsed.source, "llm");
	assert.equal(parsed.verdict, "likely-honeypot");
	assert.equal(parsed.score, 0.78);
	assert.equal(parsed.networkContext, "AS45102 external gateway");

	// LLM error -> deterministic fallback
	const fallbackOnThrow = await assessHoneypotObservation(obs, {
		llmAssess: async () => {
			throw new Error("llm_network_error");
		},
	});
	assert.equal(fallbackOnThrow.source, "deterministic-fallback");
	assert.equal(fallbackOnThrow.verdict, baseline.verdict);

	// Invalid JSON -> null from parser, fallback from assessHoneypotObservation
	assert.equal(parseHoneypotLlmJson("not json", obs, baseline), null);
	const fallbackOnNull = await assessHoneypotObservation(obs, {
		llmAssess: async () => null,
	});
	assert.equal(fallbackOnNull.source, "deterministic-fallback");
});

test("propagateHoneypotAssessment writes fact, asset metadata.honeypotRisk, and deduped finding with severity policy", () => {
	const dir = mkdtempSync(join(tmpdir(), "tengu-honeypot-prop-"));
	try {
		const store = new SqliteTenguStore(join(dir, "tengu.db"));
		const task = store.createTask({ name: "Honeypot Propagation Test" });
		store.upsertAssets([
			{
				taskId: task.id,
				kind: "site",
				value: "https://decoy.example.test",
				metadata: { tech: "nginx" },
			},
			{
				taskId: task.id,
				kind: "site",
				value: "https://mild.example.test",
			},
		]);

		// 1. Strong static-reply + port breadth -> medium severity finding
		const strongObs = makeObs({
			host: "decoy.example.test",
			portBreadth: { openCount: 15, sampleSize: 20, ratio: 0.75 },
			staticReply: { identicalBodies: 3, totalVariants: 3, statuses: [200, 200, 200] },
		});
		const strongAssessment = computeDeterministicScorecard(strongObs);
		const res1 = propagateHoneypotAssessment(store, task.id, strongAssessment, { obs: strongObs });
		assert.ok(res1.factNodeId > 0);
		assert.ok(res1.finding);
		assert.equal(res1.finding.vulnClass, "honeypot");
		assert.equal(res1.finding.severity, "medium");
		assert.equal(res1.updatedAssetIds.length, 1);

		// Verify fact node recorded with workerId === ""
		const facts = store.listExplorationNodes({ taskId: task.id, kind: "fact" }).nodes;
		assert.equal(facts.length, 1);
		assert.equal(facts[0]!.workerId, "");
		assert.equal((facts[0]!.payload as Record<string, unknown>).verdict, "likely-honeypot");

		// Verify asset metadata preserved existing keys and added honeypotRisk
		const decoyAsset = store.listAssets({ taskId: task.id }).find((a) => a.value === "https://decoy.example.test")!;
		assert.equal(decoyAsset.metadata.tech, "nginx");
		assert.equal((decoyAsset.metadata.honeypotRisk as Record<string, unknown>).verdict, "likely-honeypot");

		// Re-propagating for the same host does NOT duplicate the finding
		const resDup = propagateHoneypotAssessment(store, task.id, strongAssessment, { obs: strongObs });
		assert.equal(resDup.finding, null);
		assert.equal(store.listFindings(task.id).length, 1);

		// 2. Suspicious without strong static-reply+port-breadth combo -> info severity default
		const mildObs = makeObs({
			host: "mild.example.test",
			portBreadth: { openCount: 2, sampleSize: 20, ratio: 0.1 },
			staticReply: { identicalBodies: 0, totalVariants: 3, statuses: [200, 404, 404] },
			coherenceMismatches: 1,
			iocKeywords: ["honeypot"],
		});
		const mildAssessment = computeDeterministicScorecard(mildObs);
		assert.equal(mildAssessment.verdict, "suspicious");
		const res2 = propagateHoneypotAssessment(store, task.id, mildAssessment, { obs: mildObs });
		assert.ok(res2.finding);
		assert.equal(res2.finding.vulnClass, "honeypot");
		assert.equal(res2.finding.severity, "info");

		// 3. Prompt block & nudges
		const promptBlock = buildHoneypotPromptBlock(store, task.id);
		assert.ok(promptBlock.includes("decoy.example.test"));
		assert.ok(promptBlock.includes("likely-honeypot"));
		assert.ok(promptBlock.split("\n").length <= 8);

		const nudges = buildHoneypotNudges(store, task.id);
		assert.equal(nudges.length, 2);
		assert.ok(nudges[0]!.includes("decoy.example.test"));

		const plannerPrompt = buildPlannerPrompt(task, { honeypotBlock: promptBlock });
		const workerPrompt = buildWorkerPrompt(task, 1, "Probe target", { honeypotBlock: promptBlock });
		assert.ok(plannerPrompt.includes("Host topology:"));
		assert.ok(plannerPrompt.includes("Target integrity / honeypot preflight"));
		assert.ok(workerPrompt.includes("Target integrity / honeypot preflight"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("HoneypotAssessmentManager caches per task+host and lazy insert_assets hook skips already-assessed hosts", async () => {
	const dir = mkdtempSync(join(tmpdir(), "tengu-honeypot-cache-"));
	try {
		const store = new SqliteTenguStore(join(dir, "tengu.db"));
		const task = store.createTask({ name: "Cache & Lazy Hook Test" });
		const calls: string[] = [];

		const manager = new HoneypotAssessmentManager({
			gatherFn: async (target) => {
				const host = extractHostFromTarget(target) ?? target;
				calls.push(host);
				return makeObs({ host, resolvedIp: host });
			},
		});

		// First assessment hits gatherFn
		const first = await manager.assessHostOnce(store, task.id, "https://alpha.example.test/home");
		assert.ok(first);
		assert.equal(calls.length, 1);

		// Second assessment for same host (different URL) uses cache -> no new gather call
		const second = await manager.assessHostOnce(store, task.id, "https://alpha.example.test/admin");
		assert.equal(second?.host, "alpha.example.test");
		assert.equal(calls.length, 1);

		// Wire insert_assets hook via TenguToolSet
		let lazyPromise: Promise<unknown> = Promise.resolve();
		const toolSet = new TenguToolSet({
			store,
			evidence: new EvidenceStore(store, join(dir, "evidence")),
			listeners: new ListenerManager(),
			jobs: new JobManager(),
			scripts: new ScriptWorkspace(join(dir, "scripts")),
			vulnIntel: new VulnIntelService(store),
			taskId: task.id,
			runDir: dir,
			onAssetsInserted: (inserted) => {
				lazyPromise = manager.scheduleLazyAssessment(store, task.id, inserted);
			},
		});

		const insertTool = toolSet.workerTools().find((t) => t.name === "insert_assets")!;
		await insertTool.execute("call-1", {
			assets: [
				{ kind: "site", value: "https://alpha.example.test/api" },
				{ kind: "site", value: "https://beta.example.test" },
			],
		});
		await lazyPromise;

		// alpha was already cached, so only beta should be gathered
		assert.deepEqual(calls, ["alpha.example.test", "beta.example.test"]);

		const betaAsset = store.listAssets({ taskId: task.id }).find((a) => a.value === "https://beta.example.test")!;
		assert.equal((betaAsset.metadata.honeypotRisk as Record<string, unknown>)?.verdict, "clear");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("extractHoneypotTokens scans banners, bodies, httpx tech, and Shodan, and prompts include honeypot filtering & service fingerprint step", async () => {
	assert.deepEqual(
		extractHoneypotTokens("SSH-2.0-Cowrie_2.5.0 / OpenCanary on T-Pot"),
		["cowrie", "opencanary", "t-pot"],
	);
	assert.deepEqual(extractHoneypotTokens("nginx/1.24.0 Ubuntu"), []);

	// gatherHoneypotObservation scans httpxTech + headers + banners + bodies
	const obs = await gatherHoneypotObservation("https://tech-trap.example.test", {
		budgetMs: 5_000,
		httpxTech: ["Glastopf:3.1", "HFish"],
		deps: {
			resolveDns: async () => "203.0.113.88",
			shodanHost: async () => ({
				ok: false,
				action: "host",
				target: "203.0.113.88",
				stdout: "",
				stderr: "unavailable",
				exitCode: 1,
				discoveredPorts: [],
				discoveredHostnames: [],
			}),
			naabuTopPorts: async () => ({ available: true, ports: [80, 22] }),
			httpFetch: async () => ({
				status: 200,
				headers: { server: "nginx/1.24.0", "x-powered-by": "Dionaea" },
				body: "<html><body>Welcome</body></html>",
			}),
			grabBanner: async () => "SSH-2.0-Kippo_0.9",
			tlsxProbe: async () => ({ available: false }),
		},
	});
	assert.ok(obs.iocKeywords.includes("glastopf"));
	assert.ok(obs.iocKeywords.includes("hfish"));
	assert.ok(obs.iocKeywords.includes("dionaea"));
	assert.ok(obs.iocKeywords.includes("kippo"));

	// computeDeterministicScorecard also catches tokens in httpxTech even if iocKeywords wasn't pre-populated
	const scorecard = computeDeterministicScorecard(
		makeObs({
			iocKeywords: [],
			httpxTech: ["OpenCanary"],
			coherenceMismatches: 1,
		}),
	);
	assert.equal(scorecard.verdict, "suspicious");
	assert.ok(scorecard.evidence.some((e) => e.includes("opencanary")));

	// Prompts include service fingerprint step and honeypot filtering guidance
	const dir = mkdtempSync(join(tmpdir(), "tengu-prompt-fp-"));
	try {
		const store = new SqliteTenguStore(join(dir, "tengu.db"));
		const task = store.createTask({ name: "Prompt & Fingerprint Check" });
		const plannerPrompt = buildPlannerPrompt(task);
		const workerPrompt = buildWorkerPrompt(task, 1, "Enumerate services");
		assert.ok(plannerPrompt.includes("Service fingerprint step"));
		assert.ok(plannerPrompt.includes("Honeypot filtering"));
		assert.ok(workerPrompt.includes("Service fingerprint step"));

		// Quick round-trip of service fingerprint persistence & lookup via store facts/assets
		const fps = buildServiceFingerprints([
			{
				host: "https://app.example.test:443",
				port: 443,
				serverHeader: "nginx/1.24.0",
				techHeaders: ["PHP:8.2.1"],
			},
		]);
		assert.equal(fps.length, 1);
		assert.equal(fps[0]!.fingerprint, "nginx/1.24.0");
		persistServiceFingerprints(store, task.id, fps);
		const found = lookupServiceFingerprint(store, task.id, "app.example.test", 443);
		assert.equal(found?.fingerprint, "nginx/1.24.0");
		assert.ok(found?.shodanQuery.includes("product:nginx"));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});
