import type { InterceptEngine } from "@tengu/intercept";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import type { AgentTool, AgentToolResult } from "@earendil-works/pi-agent-core";
import {
	AssetEnricher,
	auditJavaScriptSource,
	diffHttpResponses,
	EvidenceStore,
	executeAuthRequest,
	executeHttpRequest,
	JobManager,
	ListenerManager,
	parseApiContract,
	performSessionLogin,
	probeHttpTargets,
	ReportGenerator,
	type ReportFormat,
	runAsnmap,
	runCdncheck,
	runDnsx,
	runHttpx,
	runKatana,
	runNaabu,
	runMsfvenom,
	runRea,
	runSearchsploit,
	runShodanCli,
	runSubfinder,
	type ShodanAction,
	runTlsx,
	runUrlfinder,
	ScriptWorkspace,
	VulnIntelService,
} from "@tengu/ops";
import { checkTargetScope, type AssetKind, type AssetNode, type Finding, type InterceptAction, type InterceptClass, type Severity, type TenguStore } from "@tengu/store";
import { dispatchChainIntent } from "./chain.ts";
import { checkDimensionZeroYield, inferDimension, normalizeDimension } from "./dimension.ts";
import { fallbackCurateFinding, type FindingCuratorFn } from "./finding-curator.ts";
import { buildServiceFingerprints, persistServiceFingerprints } from "./service-fingerprint.ts";
import { findSkill, formatSkillIndex, renderSkillPlaybook } from "./skills.ts";

export interface RuntimeConfigPatch {
	maxRounds?: number;
	maxWorkers?: number;
	maxTurns?: number;
	workerTimeoutSec?: number;
	intentQueueLimit?: number;
	reason?: string;
}

export interface RuntimeConfigSnapshot {
	round: number;
	maxRounds: number;
	maxWorkers: number;
	maxTurns: number;
	workerTimeoutSec: number;
	intentQueueLimit: number;
	adaptive: boolean;
}

export interface TenguToolContext {
	intercept?: InterceptEngine;
	store: TenguStore;
	evidence: EvidenceStore;
	listeners: ListenerManager;
	jobs: JobManager;
	scripts: ScriptWorkspace;
	vulnIntel: VulnIntelService;
	taskId: number;
	intentId?: number | null;
	workerId?: string;
	runDir: string;
	onGoalMet?: (reason: string) => void;
	onKillWork?: (intentId: number) => Promise<boolean> | boolean;
	onSteerWork?: (intentId: number, message: string) => Promise<boolean> | boolean;
	onStartEngagement?: (taskId: number, opts: { background?: boolean; maxRounds?: number }) => Promise<unknown> | unknown;
	onPauseEngagement?: (taskId: number) => boolean;
	onResumeEngagement?: (taskId: number) => boolean;
	onStopEngagement?: (taskId: number) => boolean;
	onTaskChanged?: (taskId: number) => void;
	/** Optional live-runtime hook allowing Planner / Main Agent to self-configure the running orchestrator process. */
	onConfigureRuntime?: (taskId: number, patch: RuntimeConfigPatch) => RuntimeConfigSnapshot | null;
	/** Optional LLM-backed Finding Curator mini-worker for semantic dedup & severity calibration. */
	findingCurator?: FindingCuratorFn;
	/** Optional callback fired whenever a finding is created or merged (used for live sibling sync). */
	onFindingRecorded?: (finding: Finding, merged: boolean, reason?: string) => void;
	/** Optional callback fired whenever assets are inserted via insert_assets (used for lazy honeypot assessment). */
	onAssetsInserted?: (assets: AssetNode[]) => void;
	/** Optional extra tools (e.g. from McpToolBridge) exposed to Planner, Worker, and Chat agents. */
	extraTools?: AgentTool<any>[];
	/** Optional directory containing custom `<id>/SKILL.md` playbooks. */
	customSkillsDir?: string;
	/** Enable automatic HTTP/HTTPS probing on newly inserted domain/subdomain/url assets. */
	httpAutoProbe?: boolean;
}

const MAX_TOOL_RESULT_CHARS = 16_000;

function ok(data: unknown): AgentToolResult {
	const raw = typeof data === "string" ? data : JSON.stringify(data, null, 2);
	const text =
		raw.length > MAX_TOOL_RESULT_CHARS
			? `${raw.slice(0, MAX_TOOL_RESULT_CHARS)}\n\n[...truncated ${raw.length - MAX_TOOL_RESULT_CHARS} chars of tool output to stay within LLM context budget; use js_audit, save_evidence, or targeted queries for large bodies...]`
			: raw;
	return { content: [{ type: "text", text }], details: data as never };
}

function fail(message: string): AgentToolResult {
	return { content: [{ type: "text", text: `Error: ${message}` }], details: { error: message }, isError: true };
}

function makeTool(
	name: string,
	label: string,
	description: string,
	mode: "parallel" | "sequential",
	properties: Record<string, unknown>,
	required: string[],
	handler: (params: Record<string, any>) => Promise<AgentToolResult> | AgentToolResult,
): AgentTool<any> {
	return {
		name,
		label,
		description,
		executionMode: mode,
		parameters: {
			type: "object",
			properties,
			required,
			additionalProperties: true,
		},
		execute: async (_toolCallId, params) => {
			try {
				return await handler((params ?? {}) as Record<string, any>);
			} catch (err) {
				return fail(err instanceof Error ? err.message : String(err));
			}
		},
	};
}

export class TenguToolSet {
	private readonly ctx: TenguToolContext;
	public goalMet = false;
	public goalMetReason = "";

	constructor(ctx: TenguToolContext) {
		this.ctx = ctx;
	}

	// ── Exploration Graph & Multi-Agent Tools (21) ────────────────────────

	private graphOverview(): AgentTool<any> {
		return makeTool(
			"graph_overview",
			"Graph Overview",
			"Get a compact strategic overview of the task's goals, constraints, intents (with lineage and token counts), recent facts, findings, hints, and asset coverage.",
			"parallel",
			{},
			[],
			() => ok(this.ctx.store.getGraphOverview(this.ctx.taskId)),
		);
	}

	private listFindings(): AgentTool<any> {
		return makeTool(
			"list_findings",
			"List Findings",
			"List confirmed vulnerabilities for the current task.",
			"parallel",
			{},
			[],
			() => ok({ findings: this.ctx.store.listFindings(this.ctx.taskId) }),
		);
	}

	private listFacts(): AgentTool<any> {
		return makeTool(
			"list_facts",
			"List Facts",
			"List recorded exploration facts with pagination and optional keyword filter.",
			"parallel",
			{
				limit: { type: "number", description: "Max items (default 20, max 100)" },
				before: { type: "number", description: "Cursor node ID for older pages" },
				q: { type: "string", description: "Substring filter on summary" },
			},
			[],
			(p) => {
				const res = this.ctx.store.listExplorationNodes({
					taskId: this.ctx.taskId,
					kind: "fact",
					limit: p.limit,
					before: p.before,
					q: p.q,
				});
				return ok({ facts: res.nodes, total: res.total, hasMore: res.hasMore, nextBefore: res.nextBefore });
			},
		);
	}

	private nodeDetail(): AgentTool<any> {
		return makeTool(
			"node_detail",
			"Node Detail",
			"Retrieve full payload and metadata of an exploration graph node by ID.",
			"parallel",
			{ id: { type: "number", description: "Exploration node ID" } },
			["id"],
			(p) => {
				const node = this.ctx.store.getExplorationNode(Number(p.id));
				return node ? ok(node) : fail(`Exploration node #${p.id} not found`);
			},
		);
	}

	private expandDigest(): AgentTool<any> {
		return makeTool(
			"expand_digest",
			"Expand Digest",
			"Expand a compact exploration node digest into full node detail plus connected edges.",
			"parallel",
			{ id: { type: "number", description: "Exploration node ID" } },
			["id"],
			(p) => {
				const node = this.ctx.store.getExplorationNode(Number(p.id));
				if (!node) return fail(`Node #${p.id} not found`);
				const edges = this.ctx.store
					.listExplorationEdges(this.ctx.taskId)
					.filter((e) => e.fromNodeId === node.id || e.toNodeId === node.id);
				return ok({ node, edges });
			},
		);
	}

	private addIntent(): AgentTool<any> {
		return makeTool(
			"add_intent",
			"Add Intent",
			"Create a new exploration intent (work directive) for a Worker agent to execute.",
			"sequential",
			{
				summary: { type: "string", description: "Clear, actionable pentest objective for the worker" },
				asset_ids: { type: "array", items: { type: "number" }, description: "Target asset IDs" },
				parent_ids: { type: "array", items: { type: "number" }, description: "Upstream node IDs this intent derives from" },
				priority: { type: "number", description: "Priority 0-10 (higher runs first)" },
				dimension: {
					type: "string",
					description: "Attack dimension (recon, authz, injection, upload, ssrf, rce, cred-reuse, data-export, payment, privesc, lateral)",
				},
				hypothesis: { type: "string", description: "Testable hypothesis grounded in existing facts" },
				success_criteria: { type: "string", description: "Concrete definition of done / expected proof" },
				continues: { type: "array", items: { type: "number" }, description: "Upstream intent IDs being continued (max depth 3)" },
			},
			["summary"],
			(p) => {
				const assetIds = Array.isArray(p.asset_ids) ? p.asset_ids.map(Number) : [];
				const continues = Array.isArray(p.continues) ? p.continues.map(Number).filter(Number.isFinite) : [];
				const maxQueue = 8; // Pojun default: defaultIntentQueueLimit = 8
				const allIntents = this.ctx.store.listExplorationNodes({ taskId: this.ctx.taskId, kind: "intent", limit: 200 }).nodes;
				const activeCount = allIntents.filter((n) => n.state === "open" || n.state === "running").length;
				if (activeCount >= maxQueue) {
					return fail(
						`Intent queue pacing limit reached (${activeCount}/${maxQueue} open+running). Wait for active workers to finish or retire stale open intents with retire_intent before adding more.`,
					);
				}

				const dimension = normalizeDimension(typeof p.dimension === "string" ? p.dimension : "") || inferDimension(String(p.summary));
				const zeroCheck = checkDimensionZeroYield(this.ctx.store, this.ctx.taskId, assetIds, dimension);
				if (zeroCheck.blocked) {
					return fail(
						`Dimension zero-yield guard: asset #${zeroCheck.assetId} already had ${zeroCheck.zeroYieldCount} zero-yield intents in dimension "${dimension}". Pivot to a different attack dimension or target.`,
					);
				}

				let continuationDepth = 0;
				for (const cid of continues) {
					const prev = this.ctx.store.getExplorationNode(cid);
					if (!prev || prev.kind !== "intent") {
						return fail(`continues #${cid} is not a valid existing intent node`);
					}
					if (prev.state === "running") {
						return fail(`continues #${cid} is still running — wait for it to finish before continuing`);
					}
					const prevDepth = Number((prev.payload as Record<string, unknown>)?.continuation_depth ?? 0);
					continuationDepth = Math.max(continuationDepth, prevDepth + 1);
				}
				if (continuationDepth > 3) {
					return fail(`Continuation depth limit (3) reached — pivot to a new attack vector or target instead of continuing again`);
				}
				const payload: Record<string, unknown> = {
					summary: String(p.summary),
					asset_ids: assetIds,
					priority: p.priority ?? 5,
					dimension,
				};
				if (typeof p.hypothesis === "string" && p.hypothesis.trim()) payload.hypothesis = p.hypothesis.trim();
				if (typeof p.success_criteria === "string" && p.success_criteria.trim()) payload.success_criteria = p.success_criteria.trim();
				if (continues.length > 0) {
					payload.continues = continues;
					payload.continuation_depth = continuationDepth;
				}
				const node = this.ctx.store.addExplorationNode({
					taskId: this.ctx.taskId,
					kind: "intent",
					state: "open",
					summary: String(p.summary),
					assetIds,
					payload,
				});
				if (Array.isArray(p.parent_ids)) {
					for (const pid of p.parent_ids) {
						this.ctx.store.addExplorationEdge(this.ctx.taskId, Number(pid), node.id, "derives");
					}
				}
				for (const cid of continues) {
					this.ctx.store.addExplorationEdge(this.ctx.taskId, cid, node.id, "derives");
				}
				return ok({ intent_id: node.id, state: node.state, summary: node.summary, dimension, continuation_depth: continuationDepth });
			},
		);
	}

	private retireIntent(): AgentTool<any> {
		return makeTool(
			"retire_intent",
			"Retire Intent",
			"Retire an open or stale intent so no worker claims it.",
			"sequential",
			{
				intent_id: { type: "number", description: "Intent node ID" },
				reason: { type: "string", description: "Why this intent is being retired" },
			},
			["intent_id"],
			(p) => {
				const updated = this.ctx.store.updateExplorationNode(Number(p.intent_id), {
					state: "retired",
					blockedReason: String(p.reason ?? "retired by planner"),
				});
				return updated ? ok({ intent_id: updated.id, state: updated.state }) : fail(`Intent #${p.intent_id} not found`);
			},
		);
	}

	private listGoals(): AgentTool<any> {
		return makeTool(
			"list_goals",
			"List Goals",
			"List all task goal nodes and their status (open/met).",
			"parallel",
			{},
			[],
			() => ok({ goals: this.ctx.store.listExplorationNodes({ taskId: this.ctx.taskId, kind: "goal", limit: 50 }).nodes }),
		);
	}

	private setGoals(): AgentTool<any> {
		return makeTool(
			"set_goals",
			"Set Goals",
			"Define or append engagement goals for the current task.",
			"sequential",
			{ goals: { type: "array", items: { type: "string" }, description: "List of goal statements" } },
			["goals"],
			(p) => {
				const created = (Array.isArray(p.goals) ? p.goals : []).map((g: unknown) =>
					this.ctx.store.addExplorationNode({
						taskId: this.ctx.taskId,
						kind: "goal",
						state: "open",
						summary: String(g),
					}),
				);
				return ok({ created });
			},
		);
	}

	private proveGoal(): AgentTool<any> {
		return makeTool(
			"prove_goal",
			"Prove Goal",
			"Mark a specific goal as met and link it to proving fact/finding node IDs.",
			"sequential",
			{
				goal_id: { type: "number", description: "Goal node ID" },
				evidence_node_ids: { type: "array", items: { type: "number" }, description: "Supporting fact/finding node IDs" },
				note: { type: "string", description: "Justification summary" },
			},
			["goal_id"],
			(p) => {
				const goal = this.ctx.store.updateExplorationNode(Number(p.goal_id), {
					state: "met",
					payload: { note: String(p.note ?? "") },
				});
				if (!goal) return fail(`Goal #${p.goal_id} not found`);
				if (Array.isArray(p.evidence_node_ids)) {
					for (const eid of p.evidence_node_ids) {
						this.ctx.store.addExplorationEdge(this.ctx.taskId, Number(eid), goal.id, "proves");
					}
				}
				return ok({ goal_id: goal.id, state: goal.state });
			},
		);
	}

	private goalMetTool(): AgentTool<any> {
		return makeTool(
			"goal_met",
			"Goal Met",
			"Signal that ALL task goals are completely achieved and conclude the engagement.",
			"sequential",
			{ reason: { type: "string", description: "Overall completion summary" } },
			["reason"],
			(p) => {
				this.goalMet = true;
				this.goalMetReason = String(p.reason ?? "All goals met");
				this.ctx.onGoalMet?.(this.goalMetReason);
				return ok({ goal_met: true, reason: this.goalMetReason });
			},
		);
	}

	private setConstraints(): AgentTool<any> {
		return makeTool(
			"set_constraints",
			"Set Constraints",
			"Set operational constraints/rules of engagement for this task.",
			"sequential",
			{ constraints: { type: "array", items: { type: "string" }, description: "Constraint statements" } },
			["constraints"],
			(p) => {
				const list = this.ctx.store.setTaskConstraints(
					this.ctx.taskId,
					Array.isArray(p.constraints) ? p.constraints.map(String) : [],
				);
				return ok({ constraints: list });
			},
		);
	}

	private addHint(): AgentTool<any> {
		return makeTool(
			"add_hint",
			"Add Hint",
			"Add a strategic operator/planner hint to the exploration graph.",
			"sequential",
			{ text: { type: "string", description: "Hint text" } },
			["text"],
			(p) => {
				const node = this.ctx.store.addExplorationNode({
					taskId: this.ctx.taskId,
					kind: "hint",
					state: "open",
					summary: String(p.text),
				});
				return ok({ hint_id: node.id, summary: node.summary });
			},
		);
	}

	private recordFact(): AgentTool<any> {
		return makeTool(
			"record_fact",
			"Record Fact",
			"Record a verified technical discovery or observation into the exploration graph.",
			"sequential",
			{
				summary: { type: "string", description: "Concise fact summary" },
				detail: { type: "string", description: "Full technical detail and evidence" },
				asset_ids: { type: "array", items: { type: "number" }, description: "Anchored asset IDs" },
			},
			["summary"],
			(p) => {
				const assetIds = Array.isArray(p.asset_ids) ? p.asset_ids.map(Number) : [];
				const missingAssets = assetIds.filter((id: number) => !this.ctx.store.getAsset(id));
				const validAssets = assetIds.filter((id: number) => !missingAssets.includes(id));

				const node = this.ctx.store.addExplorationNode({
					taskId: this.ctx.taskId,
					kind: "fact",
					state: "done",
					summary: String(p.summary),
					assetIds: validAssets,
					workerId: this.ctx.workerId ?? "",
					payload: { detail: String(p.detail ?? "") },
				});
				if (this.ctx.intentId) {
					this.ctx.store.addExplorationEdge(this.ctx.taskId, this.ctx.intentId, node.id, "yields");
				}
				if (validAssets.length > 0) {
					this.ctx.store.markAssetsTested(validAssets, this.ctx.intentId ?? null);
				}
				return ok({ fact_id: node.id, asset_ids: validAssets, missing_assets: missingAssets });
			},
		);
	}

	private reportFinding(): AgentTool<any> {
		return makeTool(
			"report_finding",
			"Report Finding",
			"Record a confirmed security vulnerability with severity, reproduction steps, and verifiable evidence.",
			"sequential",
			{
				title: { type: "string", description: "Vulnerability title" },
				vuln_class: { type: "string", description: "Vulnerability class (e.g., sqli, xss, idor, ssrf, rce)" },
				severity: { type: "string", enum: ["critical", "high", "medium", "low", "info"] },
				summary: { type: "string", description: "Concise impact summary" },
				description: { type: "string", description: "Detailed technical description" },
				reproduction: { type: "string", description: "Deterministic reproduction steps / PoC" },
				remediation: { type: "string", description: "Recommended fix" },
				evidence: { type: "string", description: "Raw command/HTTP evidence proving the issue" },
				evidence_ids: { type: "array", items: { type: "number" }, description: "Saved artifact IDs" },
				asset_ids: { type: "array", items: { type: "number" }, description: "Affected asset IDs" },
				cwe: { type: "string", description: "CWE identifier (e.g. CWE-89)" },
				cvss: { type: "number", description: "CVSS 3.1 score (0-10)" },
			},
			["title", "severity", "summary", "evidence"],
			async (p) => {
				const assetIds = Array.isArray(p.asset_ids) ? p.asset_ids.map(Number) : [];
				const evidenceIds = Array.isArray(p.evidence_ids) ? p.evidence_ids.map(Number).filter(Number.isFinite) : [];
				const vulnClass = String(p.vuln_class ?? "other").toLowerCase().replace(/_/g, "-");
				const rawEvidence = String(p.evidence ?? "");

				// Auto-persist raw evidence text into SHA-256 EvidenceStore if no artifact IDs were passed
				// (eliminates wasted follow-up evidence-linking workers).
				if (evidenceIds.length === 0 && rawEvidence.trim().length > 0) {
					try {
						const safeSlug = String(p.title)
							.toLowerCase()
							.replace(/[^a-z0-9]+/g, "-")
							.replace(/^-|-$/g, "")
							.slice(0, 48) || "finding";
						const artifact = this.ctx.evidence.saveText({
							taskId: this.ctx.taskId,
							intentId: this.ctx.intentId ?? null,
							name: `evidence-${safeSlug}.txt`,
							content: [
								`Title: ${String(p.title)}`,
								`Class: ${vulnClass} | Severity: ${String(p.severity)}`,
								p.reproduction ? `Reproduction:\n${String(p.reproduction)}\n` : "",
								`Evidence:\n${rawEvidence}`,
							]
								.filter(Boolean)
								.join("\n"),
							description: `Auto-captured PoC evidence for: ${String(p.title).slice(0, 120)}`,
						});
						evidenceIds.push(artifact.id);
					} catch {
						// Best-effort; never block finding submission
					}
				}

				const candidate = {
					title: String(p.title),
					vulnClass,
					severity: String(p.severity) as Severity,
					summary: String(p.summary),
					description: String(p.description ?? ""),
					reproduction: String(p.reproduction ?? ""),
					evidence: rawEvidence,
				};
				const existingFindings = this.ctx.store.listFindings(this.ctx.taskId);
				const decision = this.ctx.findingCurator
					? await this.ctx.findingCurator(candidate, existingFindings)
					: fallbackCurateFinding(candidate, existingFindings);

				if (decision.action === "merge" && decision.targetFindingId != null) {
					const updated =
						this.ctx.store.mergeFindingUpdate?.(decision.targetFindingId, {
							severity: decision.severity,
							title: decision.mergedTitle,
							summary: decision.mergedSummary,
							evidenceIds,
							assetIds,
							additionalEvidence: rawEvidence,
						}) ?? this.ctx.store.getFinding(decision.targetFindingId);
					if (updated) {
						if (assetIds.length > 0) {
							this.ctx.store.markAssetsTested(assetIds, this.ctx.intentId ?? null);
						}
						this.ctx.onFindingRecorded?.(updated, true, decision.reason);
						return ok({
							finding_id: updated.id,
							merged: true,
							duplicate: true,
							severity: updated.severity,
							curator_used_llm: decision.usedLlm,
							reason: decision.reason,
							message: `Merged into existing finding #${updated.id} (${updated.title})`,
							evidence_ids: updated.evidenceIds,
						});
					}
				}

				const finalSeverity = decision.severity;
				const fingerprint = createHash("sha256")
					.update(`${vulnClass}|${String(p.title).toLowerCase().trim()}`)
					.digest("hex")
					.slice(0, 24);

				const node = this.ctx.store.addExplorationNode({
					taskId: this.ctx.taskId,
					kind: "finding",
					state: "open",
					summary: `[${finalSeverity.toUpperCase()}] ${String(p.title)}`,
					assetIds,
					workerId: this.ctx.workerId ?? "",
					payload: { vuln_class: vulnClass, severity: finalSeverity, summary: p.summary },
				});
				if (this.ctx.intentId) {
					this.ctx.store.addExplorationEdge(this.ctx.taskId, this.ctx.intentId, node.id, "yields");
				}
				const finding = this.ctx.store.addFinding({
					taskId: this.ctx.taskId,
					nodeId: node.id,
					intentId: this.ctx.intentId ?? null,
					title: String(p.title),
					vulnClass,
					severity: finalSeverity,
					status: "open",
					summary: String(p.summary),
					description: String(p.description ?? ""),
					reproduction: String(p.reproduction ?? ""),
					remediation: String(p.remediation ?? ""),
					evidence: rawEvidence,
					evidenceIds,
					assetIds,
					cvss: p.cvss != null ? Number(p.cvss) : null,
					cwe: String(p.cwe ?? ""),
					fingerprint,
				});
				if (assetIds.length > 0) {
					this.ctx.store.markAssetsTested(assetIds, this.ctx.intentId ?? null);
				}
				const chain = dispatchChainIntent(this.ctx.store, {
					taskId: this.ctx.taskId,
					vulnClass,
					title: finding.title,
					summary: finding.summary,
					severity: finding.severity,
					assetIds,
					findingId: finding.id,
					findingNodeId: node.id,
					intentId: this.ctx.intentId ?? null,
				});
				this.ctx.onFindingRecorded?.(finding, false, decision.reason);
				return ok({
					finding_id: finding.id,
					finding_node_id: node.id,
					severity: finding.severity,
					evidence_ids: finding.evidenceIds,
					curator_used_llm: decision.usedLlm,
					reason: decision.reason,
					...(chain.chainIntentId ? { chain_intent_id: chain.chainIntentId, chain_dimension: chain.nextDimension, chain_note: chain.note } : {}),
					duplicate_of: null,
				});
			},
		);
	}

	private killWork(): AgentTool<any> {
		return makeTool(
			"kill_work",
			"Kill Work",
			"Abort a currently running worker executing the given intent ID.",
			"sequential",
			{ intent_id: { type: "number", description: "Running intent ID to terminate" } },
			["intent_id"],
			async (p) => {
				if (!this.ctx.onKillWork) return fail("kill_work callback unavailable in current context");
				const killed = await this.ctx.onKillWork(Number(p.intent_id));
				return ok({ intent_id: Number(p.intent_id), killed });
			},
		);
	}

	private steerWork(): AgentTool<any> {
		return makeTool(
			"steer_work",
			"Steer Work",
			"Inject a mid-run course-correction message into a running worker without killing it.",
			"sequential",
			{
				intent_id: { type: "number", description: "Running intent ID" },
				message: { type: "string", description: "Steering instruction for the worker" },
			},
			["intent_id", "message"],
			async (p) => {
				if (!this.ctx.onSteerWork) return fail("steer_work callback unavailable in current context");
				const steered = await this.ctx.onSteerWork(Number(p.intent_id), String(p.message));
				return ok({ intent_id: Number(p.intent_id), steered });
			},
		);
	}

	private getWorkerOutput(): AgentTool<any> {
		return makeTool(
			"get_worker_output",
			"Get Worker Output",
			"Retrieve the final summary output recorded for a completed/stopped intent.",
			"parallel",
			{ intent_id: { type: "number", description: "Intent ID" } },
			["intent_id"],
			(p) => {
				const node = this.ctx.store.getExplorationNode(Number(p.intent_id));
				if (!node) return fail(`Intent #${p.intent_id} not found`);
				return ok({
					intent_id: node.id,
					state: node.state,
					blocked_reason: node.blockedReason,
					output: node.payload.finalOutput ?? "",
				});
			},
		);
	}

	private getWorkerTrace(): AgentTool<any> {
		return makeTool(
			"get_worker_trace",
			"Get Worker Trace",
			"Retrieve tool call trace entries for a specific intent.",
			"parallel",
			{
				intent_id: { type: "number", description: "Intent ID" },
				limit: { type: "number", description: "Max entries (default 50)" },
			},
			["intent_id"],
			(p) =>
				ok({
					traces: this.ctx.store.listWorkerTraces({
						taskId: this.ctx.taskId,
						intentId: Number(p.intent_id),
						limit: p.limit ?? 50,
					}),
				}),
		);
	}

	private listWorkerTraces(): AgentTool<any> {
		return makeTool(
			"list_worker_traces",
			"List Worker Traces",
			"List recent tool call traces across the current task.",
			"parallel",
			{ limit: { type: "number", description: "Max entries (default 50)" } },
			[],
			(p) => ok({ traces: this.ctx.store.listWorkerTraces({ taskId: this.ctx.taskId, limit: p.limit ?? 50 }) }),
		);
	}

	private searchAllWorkerTraces(): AgentTool<any> {
		return makeTool(
			"search_all_worker_traces",
			"Search Worker Traces",
			"Search across all worker tool call arguments and outputs in the current task.",
			"parallel",
			{
				q: { type: "string", description: "Search substring" },
				limit: { type: "number", description: "Max entries (default 30)" },
			},
			["q"],
			(p) => ok({ traces: this.ctx.store.searchWorkerTraces(this.ctx.taskId, String(p.q), p.limit ?? 30) }),
		);
	}

	// ── Asset Graph & Scope Tools (6) ─────────────────────────────────────

	private insertAssets(): AgentTool<any> {
		return makeTool(
			"insert_assets",
			"Insert Assets",
			"Insert or update discovered assets (domain, subdomain, ip, cidr, port, service, site, endpoint, parameter, repo, cloud, credential) into the Asset Graph.",
			"sequential",
			{
				assets: {
					type: "array",
					items: {
						type: "object",
						properties: {
							kind: { type: "string" },
							value: { type: "string" },
							label: { type: "string" },
							metadata: { type: "object" },
						},
						required: ["kind", "value"],
					},
				},
			},
			["assets"],
			(p) => {
				const task = this.ctx.store.getTask(this.ctx.taskId);
				const items = (Array.isArray(p.assets) ? p.assets : []).map((a: Record<string, unknown>) => ({
					companyId: task?.companyId ?? null,
					taskId: this.ctx.taskId,
					kind: String(a.kind) as AssetKind,
					value: String(a.value),
					label: a.label ? String(a.label) : "",
					metadata: (a.metadata as Record<string, unknown>) ?? {},
					source: this.ctx.workerId || "agent",
				}));
				const inserted = this.ctx.store.upsertAssets(items);
				new AssetEnricher(this.ctx.store, { httpProbe: this.ctx.httpAutoProbe }).enrichInBackground(inserted);
				this.ctx.onAssetsInserted?.(inserted);
				return ok({ count: inserted.length, assets: inserted });
			},
		);
	}

	private listAssets(): AgentTool<any> {
		return makeTool(
			"list_assets",
			"List Assets",
			"List assets in the Asset Graph with optional Asset DSL query (e.g., 'kind:endpoint tested:false value~admin').",
			"parallel",
			{
				query: { type: "string", description: "Asset DSL filter" },
				kind: { type: "string", description: "Asset kind filter" },
				limit: { type: "number", description: "Max results (default 100)" },
			},
			[],
			(p) =>
				ok({
					assets: this.ctx.store.listAssets({
						taskId: this.ctx.taskId,
						kind: p.kind as AssetKind | undefined,
						query: p.query,
						limit: p.limit ?? 100,
					}),
				}),
		);
	}

	private listUntestedAssets(): AgentTool<any> {
		return makeTool(
			"list_untested_assets",
			"List Untested Assets",
			"List assets in this task that have not yet been tested by any worker.",
			"parallel",
			{ limit: { type: "number", description: "Max results (default 50)" } },
			[],
			(p) =>
				ok({
					assets: this.ctx.store.listAssets({
						taskId: this.ctx.taskId,
						tested: false,
						limit: p.limit ?? 50,
					}),
				}),
		);
	}

	private listCompanies(): AgentTool<any> {
		return makeTool(
			"list_companies",
			"List Companies",
			"List all registered companies/organizations.",
			"parallel",
			{},
			[],
			() => ok({ companies: this.ctx.store.listCompanies() }),
		);
	}

	private addCompanyScope(): AgentTool<any> {
		return makeTool(
			"add_company_scope",
			"Add Company Scope",
			"Add an authorized scope rule (or exclusion) to a company.",
			"sequential",
			{
				company_id: { type: "number" },
				pattern: { type: "string" },
				kind: { type: "string", enum: ["domain", "cidr", "ip", "url", "regex"] },
				exclude: { type: "boolean" },
				note: { type: "string" },
			},
			["company_id", "pattern", "kind"],
			(p) =>
				ok(
					this.ctx.store.addCompanyScope({
						companyId: Number(p.company_id),
						pattern: String(p.pattern),
						kind: p.kind,
						exclude: Boolean(p.exclude),
						note: String(p.note ?? ""),
					}),
				),
		);
	}

	private addTaskScope(): AgentTool<any> {
		return makeTool(
			"add_task_scope",
			"Add Task Scope",
			"Add a scope rule (or exclusion) to the current task.",
			"sequential",
			{
				pattern: { type: "string" },
				kind: { type: "string", enum: ["domain", "cidr", "ip", "url", "regex"] },
				exclude: { type: "boolean" },
				note: { type: "string" },
			},
			["pattern", "kind"],
			(p) =>
				ok(
					this.ctx.store.addTaskScope({
						taskId: this.ctx.taskId,
						pattern: String(p.pattern),
						kind: p.kind,
						exclude: Boolean(p.exclude),
						note: String(p.note ?? ""),
					}),
				),
		);
	}

	// ── Evidence & Artifacts (3) ──────────────────────────────────────────

	private saveEvidence(): AgentTool<any> {
		return makeTool(
			"save_evidence",
			"Save Evidence",
			"Save text or file evidence to the SHA-256 content-addressed Evidence Store.",
			"sequential",
			{
				name: { type: "string", description: "Artifact filename" },
				content: { type: "string", description: "Text content to save" },
				source_path: { type: "string", description: "Optional local file path to archive instead of text content" },
				kind: { type: "string", description: "Artifact kind (text, http, screenshot, poc, log)" },
				description: { type: "string" },
				finding_id: { type: "number", description: "Optional finding ID to automatically attach this artifact to" },
				finding_ids: { type: "array", items: { type: "number" }, description: "Optional finding IDs to attach this artifact to" },
			},
			["name"],
			(p) => {
				const art = p.source_path
					? this.ctx.evidence.saveFile({
							taskId: this.ctx.taskId,
							intentId: this.ctx.intentId,
							sourcePath: String(p.source_path),
							name: String(p.name),
							kind: p.kind,
							description: p.description,
						})
					: this.ctx.evidence.saveText({
							taskId: this.ctx.taskId,
							intentId: this.ctx.intentId,
							name: String(p.name),
							content: String(p.content ?? ""),
							kind: p.kind,
							description: p.description,
						});
				const linkedFindings: number[] = [];
				const targetFids = new Set<number>();
				if (p.finding_id != null) targetFids.add(Number(p.finding_id));
				if (Array.isArray(p.finding_ids)) {
					for (const fid of p.finding_ids) targetFids.add(Number(fid));
				}
				for (const fid of targetFids) {
					if (Number.isInteger(fid) && fid > 0 && this.ctx.store.linkArtifactToFinding?.(fid, art.id)) {
						linkedFindings.push(fid);
					}
				}
				return ok({ ...art, linked_findings: linkedFindings });
			},
		);
	}

	private listArtifacts(): AgentTool<any> {
		return makeTool(
			"list_artifacts",
			"List Artifacts",
			"List all evidence artifacts archived for the current task.",
			"parallel",
			{},
			[],
			() => ok({ artifacts: this.ctx.store.listArtifacts(this.ctx.taskId) }),
		);
	}

	private evidenceCheck(): AgentTool<any> {
		return makeTool(
			"evidence_check",
			"Evidence Check",
			"Verify SHA-256 integrity of a saved artifact (or all artifacts for the task).",
			"parallel",
			{ artifact_id: { type: "number", description: "Optional artifact ID; omit to check all" } },
			[],
			(p) => {
				if (p.artifact_id != null) {
					return ok(this.ctx.evidence.verifyArtifact(Number(p.artifact_id)));
				}
				const all = this.ctx.store.listArtifacts(this.ctx.taskId);
				return ok({ results: all.map((a) => this.ctx.evidence.verifyArtifact(a.id)) });
			},
		);
	}

	// ── HTTP / Auth / Diff / Contract / Probe / JS Audit (7) ──────────────

	private markUrlTested(url: string): void {
		try {
			const parsed = new URL(url);
			const normFull = `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, "").toLowerCase();
			const normPath = parsed.pathname.replace(/\/+$/, "").toLowerCase();
			const assets = this.ctx.store.listAssets({ taskId: this.ctx.taskId, tested: false });
			const matchedIds: number[] = [];
			for (const a of assets) {
				if (a.kind !== "site" && a.kind !== "endpoint") continue;
				const v = a.value.trim().replace(/\/+$/, "").toLowerCase();
				if (v === normFull || v === normPath || v === url.trim().replace(/\/+$/, "").toLowerCase()) {
					matchedIds.push(a.id);
				}
			}
			if (matchedIds.length > 0) {
				this.ctx.store.markAssetsTested(matchedIds, this.ctx.intentId ?? null);
			}
		} catch {
			// ignore invalid URL
		}
	}

	private httpRequest(): AgentTool<any> {
		return makeTool(
			"http_request",
			"HTTP Request",
			"Send an HTTP/HTTPS request and automatically record traffic to the task's traffic log.",
			"parallel",
			{
				url: { type: "string" },
				method: { type: "string" },
				headers: { type: "object" },
				body: { type: "string" },
				follow_redirects: { type: "boolean" },
				timeout_ms: { type: "number" },
			},
			["url"],
			async (p) => {
				const url = String(p.url);
				const res = await executeHttpRequest({
					url,
					method: p.method,
					headers: p.headers,
					body: p.body,
					followRedirects: p.follow_redirects,
					timeoutMs: p.timeout_ms,
					store: this.ctx.store,
					taskId: this.ctx.taskId,
					intentId: this.ctx.intentId,
				});
				this.markUrlTested(url);
				return ok(res);
			},
		);
	}

	private sessionLogin(): AgentTool<any> {
		return makeTool(
			"session_login",
			"Session Login",
			"Authenticate against a login endpoint and save captured cookies/Bearer tokens as a reusable auth profile.",
			"sequential",
			{
				profile_name: { type: "string" },
				role: { type: "string" },
				login_url: { type: "string" },
				method: { type: "string" },
				headers: { type: "object" },
				body: { type: "string" },
				token_json_path: { type: "string" },
			},
			["profile_name", "login_url"],
			async (p) =>
				ok(
					await performSessionLogin({
						store: this.ctx.store,
						taskId: this.ctx.taskId,
						intentId: this.ctx.intentId,
						profileName: String(p.profile_name),
						role: p.role,
						loginUrl: String(p.login_url),
						method: p.method,
						headers: p.headers,
						body: p.body,
						tokenJsonPath: p.token_json_path,
					}),
				),
		);
	}

	private authRequest(): AgentTool<any> {
		return makeTool(
			"auth_request",
			"Authenticated Request",
			"Send an HTTP request using a previously captured auth profile (cookies/Bearer token).",
			"parallel",
			{
				profile_name: { type: "string" },
				url: { type: "string" },
				method: { type: "string" },
				headers: { type: "object" },
				body: { type: "string" },
			},
			["profile_name", "url"],
			async (p) => {
				const url = String(p.url);
				const res = await executeAuthRequest({
					store: this.ctx.store,
					taskId: this.ctx.taskId,
					intentId: this.ctx.intentId,
					profileName: String(p.profile_name),
					url,
					method: p.method,
					headers: p.headers,
					body: p.body,
				});
				this.markUrlTested(url);
				return ok(res);
			},
		);
	}

	private diffResponses(): AgentTool<any> {
		return makeTool(
			"diff_responses",
			"Diff Responses",
			"Compare two HTTP responses (status, headers, body length, JSON keys) to detect IDOR/authz differences.",
			"parallel",
			{
				response_a: { type: "object", properties: { status: { type: "number" }, headers: { type: "object" }, body: { type: "string" } }, required: ["status", "body"] },
				response_b: { type: "object", properties: { status: { type: "number" }, headers: { type: "object" }, body: { type: "string" } }, required: ["status", "body"] },
			},
			["response_a", "response_b"],
			(p) => ok(diffHttpResponses(p.response_a, p.response_b)),
		);
	}

	private apiContract(): AgentTool<any> {
		return makeTool(
			"api_contract",
			"API Contract",
			"Fetch or parse an OpenAPI/Swagger JSON contract, list all endpoints and parameters, and auto-persist in-scope endpoints into the Asset Graph.",
			"parallel",
			{
				url: { type: "string", description: "URL to OpenAPI/Swagger JSON" },
				raw_json: { type: "string", description: "Raw OpenAPI/Swagger JSON string" },
				persist_assets: { type: "boolean", description: "Auto-insert discovered endpoints into Asset Graph (default true)" },
			},
			[],
			async (p) => {
				const raw = p.raw_json
					? String(p.raw_json)
					: (await executeHttpRequest({ url: String(p.url), store: this.ctx.store, taskId: this.ctx.taskId })).body;
				const parsed = parseApiContract(raw);
				let persistedAssets = 0;
				if (p.persist_assets !== false && parsed.endpoints.length > 0) {
					let origin = "";
					if (p.url) {
						try {
							origin = new URL(String(p.url)).origin;
						} catch {
							// ignore
						}
					}
					const toInsert = parsed.endpoints
						.slice(0, 150)
						.map((ep) => ({
							value: origin && ep.path.startsWith("/") ? `${origin}${ep.path}` : ep.path,
							method: ep.method,
						}))
						.filter((ep) => !this.assertTargetsInScope([ep.value]));
					if (toInsert.length > 0) {
						const inserted = this.ctx.store.upsertAssets(
							toInsert.map((ep) => ({
								taskId: this.ctx.taskId,
								kind: "endpoint" as const,
								value: ep.value,
								label: `${ep.method} (OpenAPI)`,
								source: "api_contract",
							})),
						);
						persistedAssets = inserted.length;
					}
				}
				return ok({ ...parsed, persistedAssets });
			},
		);
	}

	private httpProbe(): AgentTool<any> {
		return makeTool(
			"http_probe",
			"HTTP Probe",
			"Probe one or more URLs/hosts for liveness, HTTP status, title, and server technology headers.",
			"parallel",
			{
				urls: { type: "array", items: { type: "string" } },
				timeout_ms: { type: "number" },
			},
			["urls"],
			async (p) => ok({ results: await probeHttpTargets(Array.isArray(p.urls) ? p.urls.map(String) : [], p.timeout_ms) }),
		);
	}

	private browserProbe(): AgentTool<any> {
		return makeTool(
			"browser_probe",
			"Browser Probe",
			"Render an in-scope URL in a headless Chromium/Chrome browser to execute client-side JavaScript, inspect rendered SPA DOM routes, and verify DOM-level reflections.",
			"parallel",
			{
				url: { type: "string", description: "In-scope URL to render in headless browser" },
				timeout_ms: { type: "number", description: "Timeout in ms (default 15000, max 30000)" },
			},
			["url"],
			async (p) => {
				const targetUrl = String(p.url);
				const scopeErr = this.assertTargetsInScope([targetUrl]);
				if (scopeErr) return fail(scopeErr);

				let browserBin = "";
				for (const cand of ["chromium", "chromium-browser", "google-chrome", "brave-browser"]) {
					try {
						const found = execFileSync("which", [cand], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
						if (found) {
							browserBin = found;
							break;
						}
					} catch {
						// try next
					}
				}
				if (!browserBin) {
					return fail("No headless Chromium/Chrome binary found on PATH (install chromium or google-chrome)");
				}

				const timeoutMs = Math.min(30_000, Math.max(3_000, Number(p.timeout_ms ?? 15_000)));
				return new Promise<AgentToolResult>((resolve) => {
					const child = spawn(
						browserBin,
						[
							"--headless=new",
							"--disable-gpu",
							"--no-sandbox",
							"--disable-dev-shm-usage",
							"--virtual-time-budget=4000",
							"--dump-dom",
							targetUrl,
						],
						{ stdio: ["ignore", "pipe", "pipe"], detached: true },
					);
					let dom = "";
					let stderr = "";
					let settled = false;
					const finish = (timedOut = false) => {
						if (settled) return;
						settled = true;
						clearTimeout(timer);
						child.stdout?.destroy();
						child.stderr?.destroy();
						this.markUrlTested(targetUrl);
						const titleMatch = dom.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
						const links = [...new Set([...dom.matchAll(/\bhref=["']([^"']+)["']/gi)].map((m) => m[1]!).slice(0, 40))];
						resolve(
							ok({
								url: targetUrl,
								browser: browserBin,
								timed_out: timedOut,
								title: titleMatch ? titleMatch[1]!.trim().slice(0, 120) : "",
								dom_length: dom.length,
								links,
								dom_snippet: dom.slice(0, 8_000),
								...(stderr.trim() ? { stderr_snippet: stderr.slice(0, 1_000) } : {}),
							}),
						);
					};
					const timer = setTimeout(() => {
						if (child.pid) {
							try {
								process.kill(-child.pid, "SIGKILL");
							} catch {
								// ignore
							}
						}
						finish(true);
					}, timeoutMs);
					child.stdout?.on("data", (d: Buffer) => {
						if (dom.length < 128_000) dom += d.toString("utf8");
					});
					child.stderr?.on("data", (d: Buffer) => {
						if (stderr.length < 4_000) stderr += d.toString("utf8");
					});
					child.on("close", () => finish(false));
					child.on("error", () => finish(false));
				});
			},
		);
	}

	private jsAudit(): AgentTool<any> {
		return makeTool(
			"js_audit",
			"JS Audit",
			"Fetch or analyze JavaScript (or an HTML page, automatically fetching its same-origin <script src> bundles like main.js) to extract API endpoints, SPA routes, hardcoded secrets, and DOM XSS sinks, auto-persisting in-scope endpoints into the Asset Graph.",
			"parallel",
			{
				url: { type: "string", description: "URL of JS file or HTML page to fetch and audit" },
				code: { type: "string", description: "Raw JS source to analyze" },
				persist_assets: { type: "boolean", description: "Auto-insert discovered endpoints into Asset Graph (default true)" },
			},
			[],
			async (p) => {
				const source = p.code
					? String(p.code)
					: (await executeHttpRequest({ url: String(p.url), store: this.ctx.store, taskId: this.ctx.taskId })).body;
				const audit = auditJavaScriptSource(source);
				const endpointSet = new Set<string>(audit.endpoints);
				const secretMap = new Map<string, { kind: string; match: string }>(
					audit.secrets.map((s) => [`${s.kind}:${s.match}`, s]),
				);
				const sinkMap = new Map<string, { sink: string; snippet: string }>(
					audit.sinks.map((s) => [`${s.sink}:${s.snippet}`, s]),
				);
				const auditedScripts: string[] = [];

				// If given an HTML page URL, auto-discover and audit same-origin <script src> bundles (prioritizing main/app/bundle)
				if (!p.code && p.url && /<(?:!doctype\s+html|html|head|script)\b/i.test(source)) {
					try {
						const baseUrl = new URL(String(p.url));
						const scriptUrls = new Set<string>();
						for (const m of source.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)) {
							try {
								const resolved = new URL(m[1], baseUrl);
								if (resolved.origin === baseUrl.origin && !this.assertTargetsInScope([resolved.href])) {
									scriptUrls.add(resolved.href);
								}
							} catch {
								// ignore malformed src
							}
						}
						const scoreScript = (u: string): number => {
							const lower = u.toLowerCase();
							if (/\b(main|app|bundle|index)[^/]*\.m?js/.test(lower)) return 0;
							if (/chunk|routes|api/.test(lower)) return 1;
							if (/polyfill|runtime|vendor/.test(lower)) return 3;
							return 2;
						};
						const prioritized = [...scriptUrls].sort((a, b) => scoreScript(a) - scoreScript(b)).slice(0, 5);
						for (const scriptUrl of prioritized) {
							try {
								const res = await executeHttpRequest({ url: scriptUrl, store: this.ctx.store, taskId: this.ctx.taskId });
								if (res.status >= 200 && res.status < 400 && res.body) {
									auditedScripts.push(scriptUrl);
									const sub = auditJavaScriptSource(res.body);
									for (const ep of sub.endpoints) endpointSet.add(ep);
									for (const sec of sub.secrets) secretMap.set(`${sec.kind}:${sec.match}`, sec);
									for (const sink of sub.sinks) sinkMap.set(`${sink.sink}:${sink.snippet}`, sink);
								}
							} catch {
								// ignore individual script fetch failure
							}
						}
					} catch {
						// ignore base URL parse error
					}
				}

				const mergedAudit = {
					endpoints: [...endpointSet].slice(0, 120),
					secrets: [...secretMap.values()].slice(0, 50),
					sinks: [...sinkMap.values()].slice(0, 50),
					...(auditedScripts.length > 0 ? { auditedScripts } : {}),
				};

				let persistedAssets = 0;
				if (p.persist_assets !== false && mergedAudit.endpoints.length > 0) {
					let origin = "";
					if (p.url) {
						try {
							origin = new URL(String(p.url)).origin;
						} catch {
							// ignore
						}
					}
					const toInsert = mergedAudit.endpoints
						.slice(0, 100)
						.map((ep) => (origin && ep.startsWith("/") ? `${origin}${ep}` : ep))
						.filter((ep) => !this.assertTargetsInScope([ep]));
					if (toInsert.length > 0) {
						const inserted = this.ctx.store.upsertAssets(
							toInsert.map((ep) => ({
								taskId: this.ctx.taskId,
								kind: "endpoint" as const,
								value: ep,
								label: "js_audit",
								source: "js_audit",
							})),
						);
						persistedAssets = inserted.length;
					}
				}
				return ok({ ...mergedAudit, persistedAssets });
			},
		);
	}

	// ── Background Jobs & Scripts (6) ─────────────────────────────────────

	private jobStart(): AgentTool<any> {
		return makeTool(
			"job_start",
			"Start Job",
			"Start a long-running background shell command and return its job ID.",
			"sequential",
			{ command: { type: "string" }, cwd: { type: "string" } },
			["command"],
			(p) => ok(this.ctx.jobs.start(String(p.command), p.cwd ? String(p.cwd) : this.ctx.runDir)),
		);
	}

	private jobStatus(): AgentTool<any> {
		return makeTool(
			"job_status",
			"Job Status",
			"Check status of one or all background jobs.",
			"parallel",
			{ job_id: { type: "string" } },
			[],
			(p) => ok({ jobs: this.ctx.jobs.status(p.job_id) }),
		);
	}

	private jobOutput(): AgentTool<any> {
		return makeTool(
			"job_output",
			"Job Output",
			"Read recent stdout/stderr output from a background job.",
			"parallel",
			{ job_id: { type: "string" }, tail_chars: { type: "number" } },
			["job_id"],
			(p) => {
				const out = this.ctx.jobs.output(String(p.job_id), p.tail_chars);
				return out ? ok(out) : fail(`Job ${p.job_id} not found`);
			},
		);
	}

	private jobStop(): AgentTool<any> {
		return makeTool(
			"job_stop",
			"Stop Job",
			"Terminate a running background job.",
			"sequential",
			{ job_id: { type: "string" } },
			["job_id"],
			(p) => ok({ job_id: String(p.job_id), stopped: this.ctx.jobs.stop(String(p.job_id)) }),
		);
	}

	private saveScript(): AgentTool<any> {
		return makeTool(
			"save_script",
			"Save Script",
			"Save a PoC or helper script into the task's script workspace.",
			"sequential",
			{ name: { type: "string" }, content: { type: "string" } },
			["name", "content"],
			(p) => ok({ path: this.ctx.scripts.saveScript(String(p.name), String(p.content)) }),
		);
	}

	private runScript(): AgentTool<any> {
		return makeTool(
			"run_script",
			"Run Script",
			"Execute a saved script from the task's script workspace.",
			"sequential",
			{
				name: { type: "string" },
				interpreter: { type: "string", enum: ["python3", "node", "bash"] },
				args: { type: "array", items: { type: "string" } },
				timeout_ms: { type: "number" },
			},
			["name"],
			async (p) =>
				ok(
					await this.ctx.scripts.runScript(
						String(p.name),
						p.interpreter ?? "python3",
						Array.isArray(p.args) ? p.args.map(String) : [],
						p.timeout_ms,
					),
				),
		);
	}

	// ── Listener / OOB Callbacks (3) ──────────────────────────────────────

	private listenerStart(): AgentTool<any> {
		return makeTool(
			"listener_start",
			"Start Listener",
			"Start a local HTTP or TCP callback listener for verifying OOB SSRF/XXE/XSS/RCE.",
			"sequential",
			{
				id: { type: "string" },
				protocol: { type: "string", enum: ["http", "tcp"] },
				host: { type: "string" },
				port: { type: "number" },
			},
			[],
			async (p) => ok(await this.ctx.listeners.start(p)),
		);
	}

	private listenerStop(): AgentTool<any> {
		return makeTool(
			"listener_stop",
			"Stop Listener",
			"Stop an active callback listener by ID.",
			"sequential",
			{ id: { type: "string" } },
			["id"],
			async (p) => ok({ id: String(p.id), stopped: await this.ctx.listeners.stop(String(p.id)) }),
		);
	}

	private listenerSessions(): AgentTool<any> {
		return makeTool(
			"listener_sessions",
			"Listener Sessions",
			"List active listeners and captured OOB callback events.",
			"parallel",
			{ id: { type: "string" } },
			[],
			(p) => ok(this.ctx.listeners.listSessions(p.id)),
		);
	}

	// ── Vuln Intel & Nuclei (6) ───────────────────────────────────────────

	private searchVulns(): AgentTool<any> {
		return makeTool(
			"search_vulns",
			"Search Vulns",
			"Search local vulnerability intelligence (CVE/NVD/GHSA/KEV/PoC cache).",
			"parallel",
			{ query: { type: "string" }, limit: { type: "number" } },
			["query"],
			(p) => ok({ results: this.ctx.vulnIntel.search(String(p.query), p.limit) }),
		);
	}

	private getVuln(): AgentTool<any> {
		return makeTool(
			"get_vuln",
			"Get Vuln",
			"Retrieve detailed vulnerability intelligence for a CVE or advisory ID.",
			"parallel",
			{ id: { type: "string" } },
			["id"],
			(p) => {
				const v = this.ctx.vulnIntel.get(String(p.id));
				return v ? ok(v) : fail(`Vulnerability ${p.id} not found in local intel cache`);
			},
		);
	}

	private searchRecentCritical(): AgentTool<any> {
		return makeTool(
			"search_recent_critical",
			"Recent Critical Vulns",
			"List recent critical and high-severity vulnerabilities from local intel.",
			"parallel",
			{ limit: { type: "number" } },
			[],
			(p) => ok({ results: this.ctx.vulnIntel.recentCritical(p.limit) }),
		);
	}

	private getPoc(): AgentTool<any> {
		return makeTool(
			"get_poc",
			"Get PoC",
			"Retrieve cached PoC template and references for a CVE/advisory.",
			"parallel",
			{ id: { type: "string" } },
			["id"],
			(p) => ok(this.ctx.vulnIntel.getPoc(String(p.id))),
		);
	}

	private scanWithNuclei(): AgentTool<any> {
		return makeTool(
			"scan_with_nuclei",
			"Scan with Nuclei",
			"Run nuclei templates against an authorized target URL.",
			"sequential",
			{
				target: { type: "string" },
				templates: { type: "array", items: { type: "string" } },
				severity: { type: "string" },
				timeout_ms: { type: "number" },
			},
			["target"],
			async (p) =>
				ok(
					await this.ctx.vulnIntel.scanWithNuclei({
						target: String(p.target),
						templates: p.templates,
						severity: p.severity,
						timeoutMs: p.timeout_ms,
					}),
				),
		);
	}

	private netContext(): AgentTool<any> {
		return makeTool(
			"net_context",
			"Network Context",
			"Inspect local network interfaces and configured HTTP/HTTPS proxy environment.",
			"parallel",
			{},
			[],
			() => ok(this.ctx.vulnIntel.getNetworkContext()),
		);
	}

	// ── Guarded Shell Execution ───────────────────────────────────────────

	private bashTool(): AgentTool<any> {
		return makeTool(
			"bash",
			"Bash",
			"Execute a shell command in the task workspace (subject to Tengu three-layer intercept rules).",
			"sequential",
			{
				command: { type: "string", description: "Bash command to execute" },
				timeout_ms: { type: "number", description: "Timeout in ms (default 30000)" },
			},
			["command"],
			async (p) => {
				if (this.ctx.intercept) {
					const decision = await this.ctx.intercept.evaluate({
						taskId: this.ctx.taskId,
						intentId: this.ctx.intentId ?? null,
						toolName: "bash",
						toolArgs: p,
					});
					if (!decision.allowed) {
						return ok({ blocked: true, action: decision.action, rule: decision.ruleName ?? null, reason: decision.reason });
					}
				}
				const timeoutMs = Math.min(300_000, Math.max(1_000, Number(p.timeout_ms ?? 30_000)));
				return new Promise<AgentToolResult>((resolve) => {
					const child = spawn("bash", ["-lc", String(p.command)], {
						cwd: this.ctx.runDir,
						stdio: ["ignore", "pipe", "pipe"],
						detached: true,
					});
					let stdout = "";
					let stderr = "";
					let settled = false;
					const finish = (code: number, timedOut = false) => {
						if (settled) return;
						settled = true;
						clearTimeout(timer);
						child.stdout?.destroy();
						child.stderr?.destroy();
						resolve(ok({ exit_code: code, ...(timedOut ? { timed_out: true } : {}), stdout, stderr }));
					};
					const killTree = () => {
						if (child.pid) {
							try {
								process.kill(-child.pid, "SIGKILL");
							} catch {
								try {
									child.kill("SIGKILL");
								} catch {
									// already exited
								}
							}
						}
					};
					const timer = setTimeout(() => {
						killTree();
						finish(-1, true);
					}, timeoutMs);
					child.stdout?.on("data", (d: Buffer) => {
						if (stdout.length < 12_000) stdout += d.toString("utf8");
					});
					child.stderr?.on("data", (d: Buffer) => {
						if (stderr.length < 6_000) stderr += d.toString("utf8");
					});
					child.on("close", (code) => finish(code ?? -1));
					child.on("error", () => finish(-1, false));
				});
			},
		);
	}


	// ── Conversational Configuration & Engagement Control Tools ───────────

	private createTaskTool(): AgentTool<any> {
		return makeTool(
			"create_task",
			"Create Task",
			"Create a new pentest task and switch the active session context to it.",
			"sequential",
			{
				name: { type: "string", description: "Engagement / task name" },
				description: { type: "string", description: "Engagement description" },
				max_workers: { type: "number", description: "Parallel worker limit (default 3)" },
				max_turns: { type: "number", description: "Max planner rounds (default 24)" },
			},
			["name"],
			(p) => {
				const t = this.ctx.store.createTask({
					name: String(p.name),
					description: p.description ? String(p.description) : "",
					maxWorkers: p.max_workers != null ? Number(p.max_workers) : 3,
					maxTurns: p.max_turns != null ? Number(p.max_turns) : 24,
				});
				this.ctx.taskId = t.id;
				this.ctx.onTaskChanged?.(t.id);
				return ok(t);
			},
		);
	}

	private listTasksTool(): AgentTool<any> {
		return makeTool(
			"list_tasks",
			"List Tasks",
			"List all pentest tasks and their statuses.",
			"parallel",
			{},
			[],
			() => ok({ active_task_id: this.ctx.taskId, tasks: this.ctx.store.listTasks() }),
		);
	}

	private configureTaskTool(): AgentTool<any> {
		return makeTool(
			"configure_task",
			"Configure Task & Live Runtime",
			"Update parameters of the current pentest task AND live running orchestrator process (max_workers, max_rounds [0=adaptive], max_turns [0=unlimited], worker_timeout_sec, intent_queue_limit, autopilot, coverage_enabled, scope_write_guard, description, name). Call this whenever system coverage/impact telemetry shows you need more/fewer workers, rounds, queue capacity, or worker time.",
			"sequential",
			{
				name: { type: "string" },
				description: { type: "string" },
				max_workers: { type: "number", description: "Concurrent workers (1-8)" },
				max_rounds: { type: "number", description: "Planner round limit (0 = adaptive until coverage/goals converge, or 1-50)" },
				max_turns: { type: "number", description: "Per-worker tool-turn limit (0 = unlimited, bounded by worker_timeout_sec)" },
				worker_timeout_sec: { type: "number", description: "Per-worker wall-clock timeout in seconds (120-1800, default 600)" },
				intent_queue_limit: { type: "number", description: "Max open+running intents in queue (4-24, default 8)" },
				autopilot: { type: "boolean" },
				coverage_enabled: { type: "boolean" },
				scope_write_guard: { type: "boolean" },
				reason: { type: "string", description: "Brief rationale for this self-configuration change" },
			},
			[],
			(p) => {
				const clampedWorkers = p.max_workers != null ? Math.max(1, Math.min(8, Math.round(Number(p.max_workers)))) : undefined;
				const clampedTurns = p.max_turns != null ? Math.max(0, Math.min(200, Math.round(Number(p.max_turns)))) : undefined;
				const updated = this.ctx.store.updateTaskConfig(this.ctx.taskId, {
					...(p.name != null ? { name: String(p.name) } : {}),
					...(p.description != null ? { description: String(p.description) } : {}),
					...(clampedWorkers != null ? { maxWorkers: clampedWorkers } : {}),
					...(clampedTurns != null ? { maxTurns: clampedTurns } : {}),
					...(p.autopilot != null ? { autopilot: Boolean(p.autopilot) } : {}),
					...(p.coverage_enabled != null ? { coverageEnabled: Boolean(p.coverage_enabled) } : {}),
					...(p.scope_write_guard != null ? { scopeWriteGuard: Boolean(p.scope_write_guard) } : {}),
				});
				if (!updated) return fail(`Task #${this.ctx.taskId} not found`);
				const liveRuntime = this.ctx.onConfigureRuntime?.(this.ctx.taskId, {
					...(p.max_rounds != null ? { maxRounds: Number(p.max_rounds) } : {}),
					...(clampedWorkers != null ? { maxWorkers: clampedWorkers } : {}),
					...(clampedTurns != null ? { maxTurns: clampedTurns } : {}),
					...(p.worker_timeout_sec != null ? { workerTimeoutSec: Number(p.worker_timeout_sec) } : {}),
					...(p.intent_queue_limit != null ? { intentQueueLimit: Number(p.intent_queue_limit) } : {}),
					...(p.reason != null ? { reason: String(p.reason) } : {}),
				});
				return ok({ task: updated, ...(liveRuntime ? { live_runtime: liveRuntime } : {}) });
			},
		);
	}

	private listInterceptRulesTool(): AgentTool<any> {
		return makeTool(
			"list_intercept_rules",
			"List Intercept Rules",
			"List all 3-layer intercept safety rules (hard_deny, judge, ask).",
			"parallel",
			{},
			[],
			() => ok({ rules: this.ctx.store.listInterceptRules({ taskId: this.ctx.taskId }) }),
		);
	}

	private configureInterceptRuleTool(): AgentTool<any> {
		return makeTool(
			"configure_intercept_rule",
			"Configure Intercept Rule",
			"Add or update a safety intercept rule (e.g., ask before POST/DELETE or deny specific patterns).",
			"sequential",
			{
				name: { type: "string", description: "Unique rule identifier" },
				pattern: { type: "string", description: "Regex or substring pattern to match" },
				action: { type: "string", enum: ["deny", "judge", "ask", "allow"] },
				target: { type: "string", enum: ["tool_name", "tool_input"] },
				match_type: { type: "string", enum: ["regex", "string"] },
				enabled: { type: "boolean" },
				priority: { type: "number" },
				message: { type: "string" },
			},
			["name", "pattern", "action"],
			(p) => {
				const action = String(p.action) as InterceptAction;
				const ruleClass: InterceptClass = action === "deny" ? "hard_deny" : action === "judge" ? "judge" : "ask";
				const rule = this.ctx.store.upsertInterceptRule({
					name: String(p.name),
					scope: "task",
					taskId: this.ctx.taskId,
					assetPattern: "",
					target: p.target === "tool_name" ? "tool_name" : "tool_input",
					matchType: p.match_type === "string" ? "string" : "regex",
					pattern: String(p.pattern),
					action,
					ruleClass,
					rationale: "Configured via operator chat",
					message: String(p.message ?? `Triggered custom rule ${p.name}`),
					priority: p.priority != null ? Number(p.priority) : 70,
					enabled: p.enabled !== false,
					seedBatch: "custom",
					timeoutEnabled: action === "judge",
					timeoutSeconds: 20,
					timeoutAction: "deny",
				});
				return ok(rule);
			},
		);
	}

	private startEngagementTool(): AgentTool<any> {
		return makeTool(
			"start_engagement",
			"Start Engagement",
			"Launch the autonomous Planner/Worker penetration test for the current task (supports background daemon mode that survives TUI close).",
			"sequential",
			{
				background: { type: "boolean", description: "Run as detached background daemon (default true)" },
				max_rounds: { type: "number", description: "Optional max planner rounds" },
			},
			[],
			async (p) => {
				if (!this.ctx.onStartEngagement) return fail("Engagement runner unavailable in this context");
				const res = await this.ctx.onStartEngagement(this.ctx.taskId, {
					background: p.background !== false,
					maxRounds: p.max_rounds != null ? Number(p.max_rounds) : undefined,
				});
				return ok({ started: true, task_id: this.ctx.taskId, result: res });
			},
		);
	}

	private pauseEngagementTool(): AgentTool<any> {
		return makeTool(
			"pause_engagement",
			"Pause Engagement",
			"Pause the currently running autonomous engagement.",
			"sequential",
			{},
			[],
			() => ok({ task_id: this.ctx.taskId, paused: Boolean(this.ctx.onPauseEngagement?.(this.ctx.taskId)) }),
		);
	}

	private stopEngagementTool(): AgentTool<any> {
		return makeTool(
			"stop_engagement",
			"Stop Engagement",
			"Cleanly stop the currently running autonomous engagement.",
			"sequential",
			{},
			[],
			() => ok({ task_id: this.ctx.taskId, stopped: Boolean(this.ctx.onStopEngagement?.(this.ctx.taskId)) }),
		);
	}

	private generateReportTool(): AgentTool<any> {
		return makeTool(
			"generate_report",
			"Generate Report",
			"Generate a sanitized penetration test report for the current task in markdown, json, sarif, or html format.",
			"parallel",
			{ format: { type: "string", enum: ["markdown", "json", "sarif", "html"] } },
			[],
			(p) => {
				const fmt = (p.format ?? "markdown") as ReportFormat;
				const content = new ReportGenerator(this.ctx.store).generate(this.ctx.taskId, fmt, true);
				return ok({ format: fmt, content });
			},
		);
	}


	private resumeEngagementTool(): AgentTool<any> {
		return makeTool(
			"resume_engagement",
			"Resume Engagement",
			"Resume a paused autonomous engagement.",
			"sequential",
			{ task_id: { type: "number" } },
			[],
			(p) => {
				const tid = p.task_id != null ? Number(p.task_id) : this.ctx.taskId;
				const resumed = this.ctx.onResumeEngagement ? this.ctx.onResumeEngagement(tid) : false;
				return ok({ taskId: tid, resumed });
			},
		);
	}

	// ── ProjectDiscovery (pdtm) Native Recon & Probing Tools (9) ─────────

	private assertTargetsInScope(targets: string[]): string | null {
		const task = this.ctx.store.getTask(this.ctx.taskId);
		const rules = [
			...this.ctx.store.listTaskScope(this.ctx.taskId),
			...(task?.companyId ? this.ctx.store.listCompanyScope(task.companyId) : []),
		];
		if (rules.length === 0) return null;
		for (const t of targets) {
			const check = checkTargetScope(t, rules);
			if (!check.inScope) {
				return check.excludedBy
					? `Target "${t}" is excluded by scope rule: ${check.excludedBy}`
					: `Target "${t}" is outside authorized task/company scope.`;
			}
		}
		return null;
	}

	private shodanLookup(): AgentTool<any> {
		return makeTool(
			"shodan_lookup",
			"Shodan Lookup",
			"Query the Shodan CLI passively for bug-bounty/external recon (host IP banners/ports/vulns, domain DNS/subdomains, search queries, count, stats, info). Automatically persists in-scope discovered IPs and hostnames into the Asset Graph.",
			"parallel",
			{
				action: {
					type: "string",
					enum: ["host", "domain", "search", "count", "stats", "info"],
					description: "Shodan subcommand to run",
				},
				target: {
					type: "string",
					description: "IP (for host), domain (for domain), or Shodan query (for search/count/stats, e.g. 'hostname:example.com')",
				},
				fields: { type: "string", description: "Comma-separated fields for search (default ip_str,port,hostnames,org)" },
				limit: { type: "number", description: "Max search results (1-100, default 25)" },
				history: { type: "boolean", description: "Include historical records for host/domain" },
				record_type: { type: "string", description: "DNS record type filter for domain (e.g. A, CNAME, MX, TXT)" },
				timeout_sec: { type: "number", description: "Timeout in seconds (default 30)" },
				persist_assets: { type: "boolean", description: "Auto-insert in-scope discovered IPs/hostnames into Asset Graph (default true)" },
			},
			["action"],
			async (p) => {
				const action = String(p.action) as ShodanAction;
				const target = p.target != null ? String(p.target).trim() : undefined;
				if ((action === "host" || action === "domain") && target) {
					const scopeErr = this.assertTargetsInScope([target]);
					if (scopeErr) return fail(scopeErr);
				}
				const res = await runShodanCli({
					action,
					target,
					fields: typeof p.fields === "string" ? p.fields : undefined,
					limit: p.limit != null ? Number(p.limit) : undefined,
					history: Boolean(p.history),
					recordType: typeof p.record_type === "string" ? p.record_type : undefined,
					timeoutSec: p.timeout_sec != null ? Number(p.timeout_sec) : 30,
				});
				let persisted = 0;
				if (res.ok && p.persist_assets !== false && (res.discoveredIps.length > 0 || res.discoveredHostnames.length > 0)) {
					const taskRec = this.ctx.store.getTask(this.ctx.taskId);
					const scopeRules = [
						...this.ctx.store.listTaskScope(this.ctx.taskId),
						...(taskRec?.companyId ? this.ctx.store.listCompanyScope(taskRec.companyId) : []),
					];
					const isAllowed = (val: string) => (scopeRules.length === 0 ? true : checkTargetScope(val, scopeRules).inScope);
					const toUpsert: Array<{ taskId: number; kind: AssetKind; value: string; label: string; source: string }> = [];
					for (const ip of res.discoveredIps) {
						if (isAllowed(ip)) toUpsert.push({ taskId: this.ctx.taskId, kind: "ip", value: ip, label: ip, source: "shodan" });
					}
					for (const h of res.discoveredHostnames) {
						if (isAllowed(h)) toUpsert.push({ taskId: this.ctx.taskId, kind: "subdomain", value: h, label: h, source: "shodan" });
					}
					if (toUpsert.length > 0) {
						persisted = this.ctx.store.upsertAssets(toUpsert).length;
					}
				}
				return res.ok ? ok({ ...res, persistedAssets: persisted }) : fail(res.stderr || `shodan ${action} failed (exit ${res.exitCode})`);
			},
		);
	}

	private exploitdbSearch(): AgentTool<any> {
		return makeTool(
			"exploitdb_search",
			"Exploit Database Search",
			"Search the local Exploit-DB (searchsploit) for exploits by keyword/CVE. Returns normalized exploit metadata. Safe, no target interaction.",
			"parallel",
			{
				term: { type: "string", description: "Search keywords (e.g. 'Apache Struts 2.0', 'OpenSSH 8')" },
				exclude: { type: "string", description: "Exclude terms from results (pipe-separated, e.g. 'dos' or 'dos|/local/')" },
				cve: { type: "string", description: "Search by CVE instead of term (e.g. '2021-44228' or 'CVE-2021-44228')" },
				max_results: { type: "number", description: "Maximum number of results to return (default 15)" },
				timeout_sec: { type: "number", description: "Timeout in seconds (5-120, default 30)" },
			},
			["term"],
			async (p) => {
				const res = await runSearchsploit({
					term: String(p.term ?? ""),
					exclude: typeof p.exclude === "string" ? p.exclude : undefined,
					cve: typeof p.cve === "string" ? p.cve : undefined,
					maxResults: p.max_results != null ? Number(p.max_results) : undefined,
					timeoutSec: p.timeout_sec != null ? Number(p.timeout_sec) : undefined,
				});
				if (!res.ok && res.results.length === 0) {
					return fail(res.stderr || `searchsploit failed (exit ${res.exitCode})`);
				}
				return ok({
					results: res.results,
					total_count: res.totalCount,
					duration_ms: res.durationMs,
					...(res.warnings.length > 0 ? { warnings: res.warnings } : {}),
				});
			},
		);
	}


	private reaInspect(): AgentTool<any> {
		return makeTool(
			"rea_inspect",
			"REA Artifact Inspector",
			"Inspect a local binary/artifact via the `rea` reverse-engineering CLI (artifact identity + observations, byte-entropy analysis, or overview analysis). Safe — no target interaction. Note: deep `analyze` requires Ghidra/Hopper/IDA/Kuna providers; those are reported when missing.",
			"parallel",
			{
				target: { type: "string", description: "Local file or directory path to inspect" },
				command: { type: "string", description: "Subcommand to run: 'inspect-artifact' (default, works with no providers) | 'inspect-byte-entropy' | 'analyze' (requires providers — honest error when missing)" },
				timeout_sec: { type: "number", description: "Timeout in seconds (5-300, default 60)" },
			},
			["target"],
			async (p) => {
				const target = String(p.target ?? "").trim();
				const action = typeof p.command === "string" && p.command.trim() ? p.command.trim() as "inspect-artifact" | "inspect-byte-entropy" | "analyze" : "inspect-artifact";
				const res = await runRea({
					action,
					target,
					timeoutSec: p.timeout_sec != null ? Number(p.timeout_sec) : 60,
				});
				if (!res.ok && !res.parsed) {
					return fail(res.stderr || `rea ${action} failed (exit ${res.exitCode})`);
				}
				if (!res.ok) {
					// Analysis-level failure (e.g. missing providers). Surface honestly as a failed tool.
					const msg = res.warnings.length > 0 ? res.warnings[res.warnings.length - 1] : "";
					return fail(msg || res.stderr || `rea ${action} failed (exit ${res.exitCode})`);
				}
				const out: Record<string, unknown> = {
					command: res.action,
					target: res.target,
					exit_code: res.exitCode,
					duration_ms: res.durationMs,
				};
				if (res.parsed && typeof res.parsed === "object") {
					const nr = (res.parsed as Record<string, unknown>)["normalized_result"] as Record<string, unknown> | undefined;
					const subject = (res.parsed as Record<string, unknown>)["subject"] as Record<string, unknown> | undefined;
					const evidenceId = (res.parsed as Record<string, unknown>)["evidence_id"];
					const provider = (res.parsed as Record<string, unknown>)["provider"] as Record<string, unknown> | undefined;
					out.evidence_id = evidenceId;
					out.provider = provider?.["id"];
					out.subject = subject
						? { name: subject["name"], format: (subject["identity"] as Record<string, unknown> | undefined)?.["format"], kind: (subject["identity"] as Record<string, unknown> | undefined)?.["kind"] }
						: undefined;
					if (nr && typeof nr === "object") {
						out.observations = Array.isArray(nr.observations) ? nr.observations.slice(0, 8) : undefined;
						out.hypotheses = Array.isArray(nr.hypotheses) ? nr.hypotheses.slice(0, 8) : undefined;
						out.next_probes = Array.isArray(nr.next_probes) ? nr.next_probes.slice(0, 8) : undefined;
						out.coverage = nr.coverage;
					}
					// Entropy shape: surface file_entropy + runs directly
					if (res.action === "inspect-byte-entropy" && nr && typeof nr === "object") {
						out.file_entropy = nr.file_entropy;
						out.thresholds = nr.thresholds;
						out.runs = Array.isArray(nr.runs) ? nr.runs.slice(0, 12) : undefined;
						out.file_bytes = (nr.artifact as Record<string, unknown> | undefined)?.["bytes"];
					}
				}
				if (res.warnings.length > 0) {
					out.warnings = res.warnings.slice(0, 3);
				}
				if (res.stderr.trim()) {
					out.stderr = res.stderr.trim().slice(0, 2_000);
				}
				return ok(out);
			},
		);
	}

	private msfvenomGenerate(): AgentTool<any> {
		return makeTool(
			"msfvenom_generate",
			"Msfvenom Generate",
			"Generate Metasploit payloads via the msfvenom CLI (payload generation only — no target interaction, no sessions created). Returns payload text; reverse-shell payloads are discouraged for sessions but are fine to generate.",
			"parallel",
			{
				payload: { type: "string", description: "Payload to generate, e.g. linux/x64/shell_reverse_tcp, windows/meterpreter/reverse_tcp, generic/shell_reverse_tcp, php/meterpreter/reverse_tcp" },
				format: { type: "string", description: "Output format (c, raw, hex, base64, python, js, sh, ps1, war, aspx, elf, dll, exe, etc. — default c, text-safe)" },
				arch: { type: "string", description: "Target architecture (x86, x64, arm, mips, ppc, java — default: omit to let the payload decide)" },
				platform: { type: "string", description: "Target platform (windows, linux, android, php, java, jsp, ... — default: omit to let the payload decide)" },
				encode: { type: "string", description: "Encoder to use (e.g. x86/shikata_ga_nai, x64/xor)" },
				lhost: { type: "string", description: "Payload listen host (for reverse-shell payloads), e.g. 10.0.0.5" },
				lport: { type: "number", description: "Payload listen port (for reverse-shell payloads), 1-65535" },
				iterations: { type: "number", description: "Number of times to encode (default 1)" },
				timeout_sec: { type: "number", description: "Timeout in seconds (default 30)" },
			},
			["payload"],
			async (p) => {
				const res = await runMsfvenom({
					payload: String(p.payload),
					format: typeof p.format === "string" && p.format.trim() ? p.format.trim() : "c",
					arch: typeof p.arch === "string" ? p.arch : undefined,
					platform: typeof p.platform === "string" ? p.platform : undefined,
					encode: typeof p.encode === "string" ? p.encode : undefined,
					lhost: typeof p.lhost === "string" ? p.lhost : undefined,
					lport: p.lport != null ? Number(p.lport) : undefined,
					iterations: p.iterations != null ? Number(p.iterations) : undefined,
					timeoutSec: p.timeout_sec != null ? Number(p.timeout_sec) : 30,
				});
				if (!res.ok && !res.payload) {
					return fail(res.stderr || `msfvenom failed (exit ${res.exitCode})`);
				}
				return ok({
					payload: res.payload,
					binary: res.binary,
					exit_code: res.exitCode,
					duration_ms: res.durationMs,
					...(res.stderr.trim() ? { warnings: res.stderr.trim().slice(0, 2_000) } : {}),
				});
			},
		);
	}

	private subfinderEnum(): AgentTool<any> {
		return makeTool(
			"subfinder_enum",
			"Subfinder Enum",
			"Run ProjectDiscovery subfinder to passively enumerate subdomains for an authorized domain and auto-persist them into the Asset Graph.",
			"parallel",
			{
				domain: { type: "string", description: "Target root domain (e.g. example.com)" },
				all: { type: "boolean", description: "Use all passive sources (slower, broader)" },
				timeout_sec: { type: "number", description: "Timeout in seconds (default 60)" },
				persist_assets: { type: "boolean", description: "Auto-insert discovered subdomains into Asset Graph (default true)" },
			},
			["domain"],
			async (p) => {
				const domain = String(p.domain);
				const scopeErr = this.assertTargetsInScope([domain]);
				if (scopeErr) return fail(scopeErr);
				return ok(
					await runSubfinder({
						domain,
						all: Boolean(p.all),
						timeoutSec: p.timeout_sec ? Number(p.timeout_sec) : 60,
						store: this.ctx.store,
						taskId: this.ctx.taskId,
						persistAssets: p.persist_assets !== false,
					}),
				);
			},
		);
	}

	private httpxProbe(): AgentTool<any> {
		return makeTool(
			"httpx_probe",
			"HTTPX Probe",
			"Run ProjectDiscovery httpx to probe hosts/URLs with tech fingerprinting, title, server, status code, and CDN detection, auto-persisting live sites into the Asset Graph.",
			"parallel",
			{
				targets: { type: "array", items: { type: "string" }, description: "Hosts or URLs to probe" },
				follow_redirects: { type: "boolean" },
				tech_detect: { type: "boolean", description: "Enable Wappalyzer-style tech detection (default true)" },
				timeout_sec: { type: "number" },
				persist_assets: { type: "boolean" },
			},
			["targets"],
			async (p) => {
				const targets = Array.isArray(p.targets) ? p.targets.map(String) : [];
				const scopeErr = this.assertTargetsInScope(targets);
				if (scopeErr) return fail(scopeErr);
				const res = await runHttpx({
					targets,
					followRedirects: Boolean(p.follow_redirects),
					techDetect: p.tech_detect !== false,
					timeoutSec: p.timeout_sec ? Number(p.timeout_sec) : 60,
					store: this.ctx.store,
					taskId: this.ctx.taskId,
					persistAssets: p.persist_assets !== false,
				});
				if (this.ctx.taskId != null && p.persist_assets !== false && res.records.length > 0) {
					try {
						const fps = buildServiceFingerprints(
							res.records.map((r) => {
								let parsedPort = r.port ? Number(r.port) : Number.NaN;
								let protocol = "http";
								try {
									const u = new URL(r.url);
									protocol = u.protocol.replace(":", "") || "http";
									if (!Number.isFinite(parsedPort)) {
										parsedPort = u.port ? Number(u.port) : protocol === "https" ? 443 : 80;
									}
								} catch {
									if (!Number.isFinite(parsedPort)) parsedPort = 80;
								}
								return {
									host: r.url || r.host || "",
									port: parsedPort,
									protocol,
									serverHeader: r.webserver,
									techHeaders: r.tech,
									title: r.title,
								};
							}),
						);
						if (fps.length > 0) {
							persistServiceFingerprints(this.ctx.store, this.ctx.taskId, fps);
						}
					} catch {
						// Fail-open on fingerprint persistence
					}
				}
				return ok(res);
			},
		);
	}

	private naabuScan(): AgentTool<any> {
		return makeTool(
			"naabu_scan",
			"Naabu Port Scan",
			"Run ProjectDiscovery naabu fast port scanner against authorized hosts/IPs and auto-persist discovered ports into the Asset Graph.",
			"sequential",
			{
				targets: { type: "array", items: { type: "string" }, description: "Hosts or IPs to scan" },
				ports: { type: "string", description: "Port list or range (e.g. '80,443,8080' or '1-1000')" },
				top_ports: { type: "string", description: "Top ports preset ('100', '1000', 'full')" },
				rate: { type: "number", description: "Packets per second rate limit" },
				timeout_sec: { type: "number" },
				persist_assets: { type: "boolean" },
			},
			["targets"],
			async (p) => {
				const targets = Array.isArray(p.targets) ? p.targets.map(String) : [];
				const scopeErr = this.assertTargetsInScope(targets);
				if (scopeErr) return fail(scopeErr);
				const res = await runNaabu({
					targets,
					ports: p.ports ? String(p.ports) : undefined,
					topPorts: p.top_ports ? String(p.top_ports) : undefined,
					rate: p.rate ? Number(p.rate) : undefined,
					timeoutSec: p.timeout_sec ? Number(p.timeout_sec) : 90,
					store: this.ctx.store,
					taskId: this.ctx.taskId,
					persistAssets: p.persist_assets !== false,
				});
				if (this.ctx.taskId != null && p.persist_assets !== false && res.records.length > 0) {
					try {
						const fps = buildServiceFingerprints(
							res.records.map((r) => ({
								host: r.host,
								port: r.port,
								protocol: r.protocol,
							})),
						);
						if (fps.length > 0) {
							persistServiceFingerprints(this.ctx.store, this.ctx.taskId, fps);
						}
					} catch {
						// Fail-open on fingerprint persistence
					}
				}
				return ok(res);
			},
		);
	}

	private katanaCrawl(): AgentTool<any> {
		return makeTool(
			"katana_crawl",
			"Katana Crawl",
			"Run ProjectDiscovery katana web/JS crawler on an authorized URL to discover endpoints and auto-persist in-scope endpoints into the Asset Graph.",
			"parallel",
			{
				url: { type: "string", description: "Target base URL to crawl" },
				depth: { type: "number", description: "Crawl depth (1-6, default 2)" },
				js_crawl: { type: "boolean", description: "Parse JavaScript for endpoints (default true)" },
				timeout_sec: { type: "number" },
				persist_assets: { type: "boolean" },
			},
			["url"],
			async (p) => {
				const url = String(p.url);
				const scopeErr = this.assertTargetsInScope([url]);
				if (scopeErr) return fail(scopeErr);
				return ok(
					await runKatana({
						url,
						depth: p.depth ? Number(p.depth) : 2,
						jsCrawl: p.js_crawl !== false,
						timeoutSec: p.timeout_sec ? Number(p.timeout_sec) : 90,
						store: this.ctx.store,
						taskId: this.ctx.taskId,
						persistAssets: p.persist_assets !== false,
					}),
				);
			},
		);
	}

	private dnsxResolve(): AgentTool<any> {
		return makeTool(
			"dnsx_resolve",
			"DNSX Resolve",
			"Run ProjectDiscovery dnsx to resolve A/AAAA/CNAME/MX/TXT DNS records for hosts and auto-persist resolved IPs into the Asset Graph.",
			"parallel",
			{
				hosts: { type: "array", items: { type: "string" }, description: "Hostnames to resolve" },
				timeout_sec: { type: "number" },
				persist_assets: { type: "boolean" },
			},
			["hosts"],
			async (p) => {
				const hosts = Array.isArray(p.hosts) ? p.hosts.map(String) : [];
				const scopeErr = this.assertTargetsInScope(hosts);
				if (scopeErr) return fail(scopeErr);
				return ok(
					await runDnsx({
						hosts,
						timeoutSec: p.timeout_sec ? Number(p.timeout_sec) : 45,
						store: this.ctx.store,
						taskId: this.ctx.taskId,
						persistAssets: p.persist_assets !== false,
					}),
				);
			},
		);
	}

	private tlsxProbe(): AgentTool<any> {
		return makeTool(
			"tlsx_probe",
			"TLSX Probe",
			"Run ProjectDiscovery tlsx to inspect TLS certificates, ciphers, and SANs, auto-persisting in-scope SAN subdomains into the Asset Graph.",
			"parallel",
			{
				targets: { type: "array", items: { type: "string" }, description: "Hosts or host:port targets" },
				timeout_sec: { type: "number" },
				persist_assets: { type: "boolean" },
			},
			["targets"],
			async (p) => {
				const targets = Array.isArray(p.targets) ? p.targets.map(String) : [];
				const scopeErr = this.assertTargetsInScope(targets);
				if (scopeErr) return fail(scopeErr);
				return ok(
					await runTlsx({
						targets,
						timeoutSec: p.timeout_sec ? Number(p.timeout_sec) : 45,
						store: this.ctx.store,
						taskId: this.ctx.taskId,
						persistAssets: p.persist_assets !== false,
					}),
				);
			},
		);
	}

	private asnmapLookup(): AgentTool<any> {
		return makeTool(
			"asnmap_lookup",
			"ASNMap Lookup",
			"Run ProjectDiscovery asnmap to map domains, IPs, or ASNs to CIDR blocks and organization metadata.",
			"parallel",
			{
				targets: { type: "array", items: { type: "string" }, description: "Domains, IPs, or ASNs (e.g. AS15169)" },
				timeout_sec: { type: "number" },
				persist_assets: { type: "boolean" },
			},
			["targets"],
			async (p) => {
				const targets = Array.isArray(p.targets) ? p.targets.map(String) : [];
				return ok(
					await runAsnmap({
						targets,
						timeoutSec: p.timeout_sec ? Number(p.timeout_sec) : 45,
						store: this.ctx.store,
						taskId: this.ctx.taskId,
						persistAssets: p.persist_assets !== false,
					}),
				);
			},
		);
	}

	private cdncheckClassify(): AgentTool<any> {
		return makeTool(
			"cdncheck_classify",
			"CDNCheck Classify",
			"Run ProjectDiscovery cdncheck to identify whether target IPs/hosts sit behind a CDN, WAF, or cloud provider.",
			"parallel",
			{
				targets: { type: "array", items: { type: "string" }, description: "IPs or hostnames to classify" },
				timeout_sec: { type: "number" },
			},
			["targets"],
			async (p) => {
				const targets = Array.isArray(p.targets) ? p.targets.map(String) : [];
				return ok(
					await runCdncheck({
						targets,
						timeoutSec: p.timeout_sec ? Number(p.timeout_sec) : 45,
					}),
				);
			},
		);
	}

	private urlfinderEnum(): AgentTool<any> {
		return makeTool(
			"urlfinder_enum",
			"URLFinder Enum",
			"Run ProjectDiscovery urlfinder to passively discover historical URLs/endpoints for an authorized domain and auto-persist in-scope endpoints.",
			"parallel",
			{
				domain: { type: "string", description: "Target root domain" },
				timeout_sec: { type: "number" },
				persist_assets: { type: "boolean" },
			},
			["domain"],
			async (p) => {
				const domain = String(p.domain);
				const scopeErr = this.assertTargetsInScope([domain]);
				if (scopeErr) return fail(scopeErr);
				return ok(
					await runUrlfinder({
						domain,
						timeoutSec: p.timeout_sec ? Number(p.timeout_sec) : 60,
						store: this.ctx.store,
						taskId: this.ctx.taskId,
						persistAssets: p.persist_assets !== false,
					}),
				);
			},
		);
	}

	private loadSkillTool(): AgentTool<any> {
		return makeTool(
			"load_skill",
			"Load Skill",
			"Load a specialized penetration testing skill playbook by ID (or omit ID to list all 23 skills).",
			"parallel",
			{ id: { type: "string", description: "Skill ID (e.g. api-security-testing, web-attack-methods, src-hunting)" } },
			[],
			(p) => {
				if (!p.id) return ok(formatSkillIndex(this.ctx.customSkillsDir));
				const skill = findSkill(String(p.id), this.ctx.customSkillsDir);
				return skill ? ok(renderSkillPlaybook(skill)) : fail(`Skill "${p.id}" not found. Call load_skill with no arguments to list all skills.`);
			},
		);
	}

	// ── Role-Based Tool Suites ────────────────────────────────────────────

	plannerTools(): AgentTool<any>[] {
		return [
			this.graphOverview(),
			this.listFindings(),
			this.listFacts(),
			this.nodeDetail(),
			this.expandDigest(),
			this.addIntent(),
			this.retireIntent(),
			this.listGoals(),
			this.setGoals(),
			this.proveGoal(),
			this.goalMetTool(),
			this.setConstraints(),
			this.addHint(),
			this.killWork(),
			this.steerWork(),
			this.getWorkerOutput(),
			this.getWorkerTrace(),
			this.listWorkerTraces(),
			this.searchAllWorkerTraces(),
			this.listAssets(),
			this.listUntestedAssets(),
			this.insertAssets(),
			this.addTaskScope(),
			this.configureTaskTool(),
			this.listInterceptRulesTool(),
			this.listCompanies(),
			this.listArtifacts(),
			this.evidenceCheck(),
			this.searchVulns(),
			this.getVuln(),
			this.searchRecentCritical(),
			this.loadSkillTool(),
			...(this.ctx.extraTools ?? []),
		];
	}

	workerTools(): AgentTool<any>[] {
		return [
			this.graphOverview(),
			this.listFindings(),
			this.listFacts(),
			this.nodeDetail(),
			this.expandDigest(),
			this.recordFact(),
			this.reportFinding(),
			this.insertAssets(),
			this.listAssets(),
			this.listUntestedAssets(),
			this.saveEvidence(),
			this.listArtifacts(),
			this.evidenceCheck(),
			this.httpRequest(),
			this.sessionLogin(),
			this.authRequest(),
			this.diffResponses(),
			this.apiContract(),
			this.httpProbe(),
			this.jsAudit(),
			this.browserProbe(),
			this.jobStart(),
			this.jobStatus(),
			this.jobOutput(),
			this.jobStop(),
			this.saveScript(),
			this.runScript(),
			this.listenerStart(),
			this.listenerStop(),
			this.listenerSessions(),
			this.searchVulns(),
			this.getVuln(),
			this.searchRecentCritical(),
			this.getPoc(),
			this.scanWithNuclei(),
			this.subfinderEnum(),
			this.msfvenomGenerate(),
			this.shodanLookup(),
			this.exploitdbSearch(),
			this.reaInspect(),
			this.httpxProbe(),
			this.naabuScan(),
			this.katanaCrawl(),
			this.dnsxResolve(),
			this.tlsxProbe(),
			this.asnmapLookup(),
			this.cdncheckClassify(),
			this.urlfinderEnum(),
			this.netContext(),
			this.bashTool(),
			this.loadSkillTool(),
			...(this.ctx.extraTools ?? []),
		];
	}

	retesterTools(): AgentTool<any>[] {
		return [
			this.listFindings(),
			this.nodeDetail(),
			this.saveEvidence(),
			this.evidenceCheck(),
			this.httpRequest(),
			this.sessionLogin(),
			this.authRequest(),
			this.diffResponses(),
			this.httpProbe(),
			this.saveScript(),
			this.runScript(),
			this.bashTool(),
		];
	}

	allTools(): AgentTool<any>[] {
		const map = new Map<string, AgentTool<any>>();
		for (const t of [
			...this.plannerTools(),
			...this.workerTools(),
			this.addCompanyScope(),
			this.addTaskScope(),
			this.createTaskTool(),
			this.listTasksTool(),
			this.configureTaskTool(),
			this.listInterceptRulesTool(),
			this.configureInterceptRuleTool(),
			this.startEngagementTool(),
			this.pauseEngagementTool(),
			this.resumeEngagementTool(),
			this.stopEngagementTool(),
			this.generateReportTool(),
		]) {
			map.set(t.name, t);
		}
		return [...map.values()];
	}
}
