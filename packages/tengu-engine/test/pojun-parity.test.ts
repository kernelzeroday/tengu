import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { EvidenceStore, JobManager, ListenerManager, ScriptWorkspace, VulnIntelService } from "@tengu/ops";
import { SqliteTenguStore } from "@tengu/store";
import {
	buildColdDigest,
	buildWorkerPrompt,
	chainNext,
	checkDimensionZeroYield,
	dispatchChainIntent,
	inferDimension,
	normalizeDimension,
	renderPacingGuidance,
	TenguToolSet,
} from "../src/index.ts";

test("Pojun parity: dimension normalization, inference, and zero-yield guard", () => {
	const dir = mkdtempSync(join(tmpdir(), "tengu-pojun-dim-"));
	try {
		const store = new SqliteTenguStore(join(dir, "tengu.db"));
		const task = store.createTask({ name: "Dimension Test" });
		const [asset] = store.upsertAssets([{ taskId: task.id, kind: "endpoint", value: "http://example.test/api/search" }]);

		assert.equal(normalizeDimension("sqli"), "injection");
		assert.equal(normalizeDimension("BOLA"), "authz");
		assert.equal(inferDimension("Test SQL injection on /rest/products/search"), "injection");
		assert.equal(inferDimension("Verify IDOR cross-account access on /api/Users"), "authz");

		// Two zero-yield exhausted intents on (asset, injection) must trigger zero-yield block
		store.addExplorationNode({
			taskId: task.id,
			kind: "intent",
			state: "exhausted",
			summary: "SQLi attempt 1",
			assetIds: [asset!.id],
			payload: { dimension: "injection" },
		});
		assert.equal(checkDimensionZeroYield(store, task.id, [asset!.id], "injection").blocked, false);

		store.addExplorationNode({
			taskId: task.id,
			kind: "intent",
			state: "exhausted",
			summary: "SQLi attempt 2",
			assetIds: [asset!.id],
			payload: { dimension: "injection" },
		});
		const blocked = checkDimensionZeroYield(store, task.id, [asset!.id], "injection");
		assert.equal(blocked.blocked, true);
		assert.equal(blocked.zeroYieldCount, 2);

		// A different dimension on the same asset is still allowed
		assert.equal(checkDimensionZeroYield(store, task.id, [asset!.id], "authz").blocked, false);
		store.close();
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("Pojun parity: automatic attack-chain continuation on HIGH/CRITICAL findings", async () => {
	const dir = mkdtempSync(join(tmpdir(), "tengu-pojun-chain-"));
	try {
		const store = new SqliteTenguStore(join(dir, "tengu.db"));
		const task = store.createTask({ name: "Chain Test" });
		const [asset] = store.upsertAssets([{ taskId: task.id, kind: "endpoint", value: "http://example.test/rest/products/search" }]);

		assert.equal(chainNext("injection")?.nextDimension, "data-export");
		assert.equal(chainNext("cred-reuse")?.nextDimension, "privesc");

		const toolSet = new TenguToolSet({
			store,
			evidence: new EvidenceStore(store, join(dir, "evidence")),
			listeners: new ListenerManager(),
			jobs: new JobManager(),
			scripts: new ScriptWorkspace(join(dir, "scripts")),
			vulnIntel: new VulnIntelService(store),
			taskId: task.id,
			runDir: dir,
		});

		const reportTool = toolSet.workerTools().find((t) => t.name === "report_finding")!;
		const res = await reportTool.execute("c1", {
			title: "SQLi in /rest/products/search",
			vuln_class: "sqli",
			severity: "critical",
			summary: "Unauthenticated SQL injection via q parameter",
			evidence: "GET /rest/products/search?q='))-- 200 OK",
			asset_ids: [asset!.id],
		});
		const details = res.details as { finding_id: number; chain_intent_id?: number; chain_dimension?: string };
		assert.ok(details.chain_intent_id, "CRITICAL SQLi must auto-dispatch a chained data-export intent");
		assert.equal(details.chain_dimension, "data-export");

		// Duplicate chain call for same finding must be suppressed
		const dup = dispatchChainIntent(store, {
			taskId: task.id,
			vulnClass: "sqli",
			title: "SQLi in /rest/products/search",
			summary: "same",
			severity: "critical",
			assetIds: [asset!.id],
			findingId: details.finding_id,
			findingNodeId: details.chain_intent_id!,
		});
		assert.equal(dup.chainIntentId, null);

		// Verify verification-depth hard tail & pacing guidance
		const wp = buildWorkerPrompt(task, 1, "Exploit SQLi");
		assert.match(wp, /Full-Impact Verification Protocol \(L0 -> L4\)/);
		assert.match(wp, /Authorization Framing/);
		assert.match(renderPacingGuidance(9, 3, 4), /4 \/ queue threshold 9/);

		// Verify cold-graph digest compacts older nodes cleanly
		const fakeNodes = Array.from({ length: 18 }, (_, i) => ({
			id: i + 1,
			taskId: task.id,
			kind: "fact" as const,
			state: "done",
			summary: `Fact #${i + 1}`,
			assetIds: [],
			workerId: "",
			payload: {},
			blockedReason: "",
			createdAt: "",
			updatedAt: "",
		}));
		const digest = buildColdDigest(fakeNodes, [], 12, 8);
		assert.ok(digest);
		assert.equal(digest.olderFactCount, 6);
		assert.equal(digest.factHighlights.length, 6);

		// Verify live runtime self-configuration via configure_task
		let capturedPatch: any = null;
		const selfAdminTools = new TenguToolSet({
			store,
			evidence: new EvidenceStore(store, join(dir, "evidence")),
			listeners: new ListenerManager(),
			jobs: new JobManager(),
			scripts: new ScriptWorkspace(join(dir, "scripts")),
			vulnIntel: new VulnIntelService(store),
			taskId: task.id,
			runDir: dir,
			onConfigureRuntime: (_tid, patch) => {
				capturedPatch = patch;
				return {
					round: 2,
					maxRounds: patch.maxRounds ?? 0,
					maxWorkers: patch.maxWorkers ?? 3,
					maxTurns: patch.maxTurns ?? 0,
					workerTimeoutSec: patch.workerTimeoutSec ?? 600,
					intentQueueLimit: patch.intentQueueLimit ?? 8,
					adaptive: (patch.maxRounds ?? 0) === 0,
				};
			},
		});
		const cfgTool = selfAdminTools.plannerTools().find((t) => t.name === "configure_task")!;
		const cfgRes = await cfgTool.execute("cfg-1", {
			max_workers: 5,
			max_rounds: 0,
			worker_timeout_sec: 900,
			intent_queue_limit: 14,
			reason: "Large composite surface with untouched rce/upload dimensions",
		});
		const cfgDetails = cfgRes.details as any;
		assert.equal(cfgDetails.task.maxWorkers, 5);
		assert.equal(cfgDetails.live_runtime.adaptive, true);
		assert.equal(cfgDetails.live_runtime.workerTimeoutSec, 900);
		assert.equal(cfgDetails.live_runtime.intentQueueLimit, 14);
		assert.equal(capturedPatch.maxWorkers, 5);
		assert.equal(capturedPatch.maxRounds, 0);
		store.close();
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});
