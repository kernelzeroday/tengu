import { appendFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { Agent, type AgentTool, type BeforeToolCallContext, type StreamFn } from "@earendil-works/pi-agent-core";
import type { Api, Model } from "@earendil-works/pi-ai";
import type { InterceptEngine } from "@tengu/intercept";
import {
	auditJavaScriptSource,
	EvidenceStore,
	JobManager,
	ListenerManager,
	maskSecrets,
	NotificationDispatcher,
	ScriptWorkspace,
	VulnIntelService,
} from "@tengu/ops";
import { checkTargetScope, type FindingRetest, type SideQuestion, type Task, type TenguStore } from "@tengu/store";
import { buildColdDigest } from "./coldgraph.ts";
import { compactAgentMessages } from "./compaction.ts";
import { AttackDimensions, inferDimension, normalizeDimension } from "./dimension.ts";
import { createLlmFindingCurator } from "./finding-curator.ts";
import {
	buildHoneypotNudges,
	buildHoneypotPromptBlock,
	createLlmHoneypotAssessor,
	HoneypotAssessmentManager,
	type HoneypotGatherFn,
	type HoneypotRunCallbacks,
} from "./honeypot.ts";
import { renderBacklogHygiene, renderPacingGuidance } from "./hygiene-pacing.ts";
import { detectRefusal, LlmPool } from "./llm-pool.ts";
import { type LiveAgentStatus, type LiveTaskStatusSnapshot, writeLiveStatusSnapshot } from "./live-status.ts";
import { buildPlannerPrompt, buildRetesterPrompt, buildWorkerPrompt } from "./prompts.ts";
import { type RuntimeConfigPatch, type RuntimeConfigSnapshot, type TenguToolContext, TenguToolSet } from "./tools.ts";

function isTransientLlmError(msg: string): boolean {
	return /ENOTFOUND|ECONNRESET|ECONNREFUSED|ETIMEDOUT|EAI_AGAIN|fetch failed|Connection error|socket hang up|\b429\b|\b502\b|\b503\b|\b504\b/i.test(
		msg,
	);
}

async function promptWithRetry(
	agent: Agent,
	promptText: string,
	shouldStop: () => boolean,
	onRetry: (attempt: number, delayMs: number, errMsg: string) => void,
	maxRetries = 3,
): Promise<void> {
	for (let attempt = 0; attempt <= maxRetries; attempt++) {
		try {
			await agent.prompt(promptText);
		} catch (err) {
			const msg = err instanceof Error ? err.message : String(err);
			if (attempt < maxRetries && !shouldStop() && isTransientLlmError(msg)) {
				const delayMs = 2000 * 2 ** attempt;
				onRetry(attempt + 1, delayMs, msg);
				await new Promise((r) => setTimeout(r, delayMs));
				continue;
			}
			throw err;
		}
		const errMsg = agent.state.errorMessage;
		if (errMsg && !shouldStop() && attempt < maxRetries && isTransientLlmError(errMsg)) {
			const delayMs = 2000 * 2 ** attempt;
			onRetry(attempt + 1, delayMs, errMsg);
			await new Promise((r) => setTimeout(r, delayMs));
			continue;
		}
		return;
	}
}

export interface TenguEngineEvent {
	type:
		| "task_started"
		| "task_paused"
		| "task_resumed"
		| "task_stopped"
		| "planner_round"
		| "planner_statement"
		| "runtime_configured"
		| "worker_started"
		| "worker_finished"
		| "tool_call"
		| "intercept_blocked"
		| "finding_reported"
		| "task_completed"
		| "info"
		| "error";
	taskId: number;
	intentId?: number;
	message: string;
	data?: unknown;
	timestamp: string;
}

export interface TenguOrchestratorOptions {
	store: TenguStore;
	intercept: InterceptEngine;
	pool: LlmPool;
	streamFn: StreamFn;
	workspaceDir: string;
	logFilePath?: string;
	onEvent?: (event: TenguEngineEvent) => void;
	/** Optional extra tools (e.g. MCP tools from McpToolBridge). */
	extraTools?: AgentTool<any>[];
	/** Optional custom skills directory containing `<id>/SKILL.md`. */
	customSkillsDir?: string;
	/** Enable automatic HTTP/HTTPS probing on newly inserted assets. */
	httpAutoProbe?: boolean;
	/** Enable bounded honeypot-awareness preflight & lazy assessment (default: true). */
	honeypotPreflight?: boolean;
	/** Optional gatherer override for honeypot assessment (primarily for tests). */
	honeypotGatherFn?: HoneypotGatherFn;
}

interface TaskRunControl {
	paused: boolean;
	stopped: boolean;
	resumeResolvers: Array<() => void>;
	activePlanner: Agent | null;
	round: number;
	maxRounds: number;
	workerTimeoutSec: number;
	intentQueueLimit: number;
	model: string;
	startedAt: string;
	startedMs: number;
	totalTokensGenerated: number;
	agents: Map<string, LiveAgentStatus>;
}

export function extractTargetFromArgs(args: unknown): string | undefined {
	if (!args || typeof args !== "object") return undefined;
	const rec = args as Record<string, unknown>;
	for (const k of ["url", "login_url", "target", "domain"]) {
		if (typeof rec[k] === "string" && rec[k]) return rec[k] as string;
	}
	for (const arrKey of ["urls", "targets", "hosts"]) {
		const arr = rec[arrKey];
		if (Array.isArray(arr) && typeof arr[0] === "string" && arr[0]) {
			return arr[0];
		}
	}
	// MCP module tools (e.g. msf_module_execute) take a nested `options` object
	// whose keys are Metasploit datastore options such as RHOSTS/RHOST, RPORT, etc.
	const nestedKeys = ["options", "datastore", "module_options", "arguments"];
	for (const parentKey of nestedKeys) {
		const nested = rec[parentKey];
		if (!nested || typeof nested !== "object" || Array.isArray(nested)) continue;
		const nestedRec = nested as Record<string, unknown>;
		for (const k of ["RHOSTS", "RHOST", "HOSTS", "HOST"]) {
			const val = nestedRec[k];
			if (typeof val === "string" && val.trim()) return val.trim();
			if (Array.isArray(val) && typeof val[0] === "string" && val[0].trim()) return val[0].trim();
		}
		// fallback: any RHOSTS-like key (RHOSTS, RHOSTS_COOKIE, ...)
		for (const k of Object.keys(nestedRec)) {
			if (!/^RHOST/i.test(k)) continue;
			const val = nestedRec[k];
			if (typeof val === "string" && val.trim()) return val.trim();
			if (Array.isArray(val) && typeof val[0] === "string" && val[0].trim()) return val[0].trim();
		}
	}
	return undefined;
}

export class TenguOrchestrator {
	private readonly store: TenguStore;
	private readonly intercept: InterceptEngine;
	private readonly pool: LlmPool;
	private readonly streamFn: StreamFn;
	private readonly workspaceDir: string;
	public readonly logFilePath: string;
	private readonly onEvent?: (event: TenguEngineEvent) => void;
	private extraTools: AgentTool<any>[];
	private readonly customSkillsDir?: string;
	private readonly httpAutoProbe?: boolean;
	private readonly honeypotPreflightEnabled: boolean;
	private readonly honeypotManager: HoneypotAssessmentManager;

	public readonly evidence: EvidenceStore;
	public readonly listeners: ListenerManager;
	public readonly jobs: JobManager;
	public readonly vulnIntel: VulnIntelService;
	public readonly notifier: NotificationDispatcher;

	private readonly activeWorkers = new Map<number, Agent>();
	private readonly taskControls = new Map<number, TaskRunControl>();
	private readonly runNarratives = new Map<
		number,
		{
			runtimeConfigHistory: Array<{ timestamp: string; round: number; patch: RuntimeConfigPatch; snapshot: RuntimeConfigSnapshot }>;
			agentStatements: Array<{ timestamp: string; round: number; role: string; text: string }>;
		}
	>();

	public getStatusFilePath(taskId: number): string {
		return join(dirname(this.workspaceDir), `run-${taskId}.status.json`);
	}

	/**
	 * Per-engagement log file — isolates each run's trace into its own file so
	 * `tengu logs` shows the runs separately (and does not mix them in one log).
	 * The engine writes one line per emitted event here, not to the shared
	 * `logFilePath` fallback (which is only used for events before a task is
	 * resolved).
	 */
	public getTaskLogPath(taskId: number): string {
		return join(dirname(this.workspaceDir), "runs", `task-${taskId}.tengu.log`);
	}

	public getLiveStatus(taskId: number): LiveTaskStatusSnapshot | null {
		const ctrl = this.taskControls.get(taskId);
		if (!ctrl) return null;
		const elapsedSec = Math.max(0.5, (Date.now() - ctrl.startedMs) / 1000);
		return {
			taskId,
			pid: process.pid,
			status: ctrl.stopped ? "stopped" : ctrl.paused ? "paused" : "running",
			model: ctrl.model,
			round: ctrl.round,
			maxRounds: ctrl.maxRounds,
			totalTokensGenerated: ctrl.totalTokensGenerated,
			tokensPerSec: Math.round((ctrl.totalTokensGenerated / elapsedSec) * 10) / 10,
			startedAt: ctrl.startedAt,
			updatedAt: new Date().toISOString(),
			agents: [...ctrl.agents.values()],
		};
	}

	public getRunNarrative(taskId: number): {
		runtimeConfigHistory: Array<{ timestamp: string; round: number; patch: RuntimeConfigPatch; snapshot: RuntimeConfigSnapshot }>;
		agentStatements: Array<{ timestamp: string; round: number; role: string; text: string }>;
	} {
		return this.runNarratives.get(taskId) ?? { runtimeConfigHistory: [], agentStatements: [] };
	}

	public configureRunningTask(taskId: number, patch: RuntimeConfigPatch): RuntimeConfigSnapshot | null {
		const ctrl = this.taskControls.get(taskId);
		const taskRec = this.store.getTask(taskId);
		if (!ctrl) return null;
		if (patch.maxRounds != null && Number.isFinite(patch.maxRounds)) {
			ctrl.maxRounds = Math.max(0, Math.min(50, Math.round(patch.maxRounds)));
		}
		if (patch.workerTimeoutSec != null && Number.isFinite(patch.workerTimeoutSec)) {
			ctrl.workerTimeoutSec = Math.max(120, Math.min(1800, Math.round(patch.workerTimeoutSec)));
		}
		if (patch.intentQueueLimit != null && Number.isFinite(patch.intentQueueLimit)) {
			ctrl.intentQueueLimit = Math.max(4, Math.min(24, Math.round(patch.intentQueueLimit)));
		}
		const maxWorkers =
			patch.maxWorkers != null && Number.isFinite(patch.maxWorkers)
				? Math.max(1, Math.min(8, Math.round(patch.maxWorkers)))
				: taskRec?.maxWorkers ?? 3;
		const maxTurns =
			patch.maxTurns != null && Number.isFinite(patch.maxTurns)
				? Math.max(0, Math.min(200, Math.round(patch.maxTurns)))
				: taskRec?.maxTurns ?? 0;
		const snap: RuntimeConfigSnapshot = {
			round: ctrl.round,
			maxRounds: ctrl.maxRounds,
			maxWorkers,
			maxTurns,
			workerTimeoutSec: ctrl.workerTimeoutSec,
			intentQueueLimit: ctrl.intentQueueLimit,
			adaptive: ctrl.maxRounds === 0,
		};
		const narrative = this.runNarratives.get(taskId) ?? { runtimeConfigHistory: [], agentStatements: [] };
		narrative.runtimeConfigHistory.push({
			timestamp: new Date().toISOString(),
			round: ctrl.round,
			patch,
			snapshot: snap,
		});
		this.runNarratives.set(taskId, narrative);
		this.flushLiveStatus(taskId);
		this.emit(
			"runtime_configured",
			taskId,
			`Self-configured runtime: max_rounds=${snap.maxRounds === 0 ? "auto" : snap.maxRounds}, max_workers=${snap.maxWorkers}, max_turns=${snap.maxTurns}, worker_timeout_sec=${snap.workerTimeoutSec}, intent_queue_limit=${snap.intentQueueLimit}${patch.reason ? ` — ${patch.reason}` : ""}`,
			{ data: { patch, snapshot: snap } },
		);
		return snap;
	}

	private flushLiveStatus(taskId: number, finalStatus?: LiveTaskStatusSnapshot["status"]): void {
		const snap = this.getLiveStatus(taskId);
		if (!snap) return;
		if (finalStatus) snap.status = finalStatus;
		writeLiveStatusSnapshot(this.getStatusFilePath(taskId), snap);
	}

	constructor(options: TenguOrchestratorOptions) {
		this.store = options.store;
		this.intercept = options.intercept;
		this.pool = options.pool;
		this.streamFn = options.streamFn;
		this.workspaceDir = options.workspaceDir;
		this.logFilePath = options.logFilePath ?? join(dirname(this.workspaceDir), "tengu.log");
		this.onEvent = options.onEvent;

		this.evidence = new EvidenceStore(this.store, join(this.workspaceDir, "evidence"));
		this.listeners = new ListenerManager();
		this.jobs = new JobManager();
		this.vulnIntel = new VulnIntelService(this.store);
		this.notifier = new NotificationDispatcher(this.store);
		this.extraTools = options.extraTools ?? [];
		this.customSkillsDir = options.customSkillsDir;
		this.httpAutoProbe = options.httpAutoProbe;
		this.honeypotPreflightEnabled = options.honeypotPreflight ?? true;
		this.honeypotManager = new HoneypotAssessmentManager({ gatherFn: options.honeypotGatherFn });
	}

	setExtraTools(tools: AgentTool<any>[]): void {
		this.extraTools = tools;
	}

	private appendLogFile(line: string, taskId?: number): void {
		const target = taskId != null ? this.getTaskLogPath(taskId) : this.logFilePath;
		try {
			mkdirSync(dirname(target), { recursive: true });
			appendFileSync(target, `${line}\n`, "utf8");
		} catch {
			// Best-effort file logging
		}
	}

	private emit(
		type: TenguEngineEvent["type"],
		taskId: number,
		message: string,
		extra?: { intentId?: number; data?: unknown },
	): void {
		const timestamp = new Date().toISOString();
		const intentTag = extra?.intentId != null ? ` intent=#${extra.intentId}` : "";
		this.appendLogFile(`${timestamp} [task=#${taskId}${intentTag}] [${type}] ${maskSecrets(message)}`, taskId);
		this.onEvent?.({
			type,
			taskId,
			intentId: extra?.intentId,
			message,
			data: extra?.data,
			timestamp,
		});
	}

	// ── Pause / Resume / Stop Controls ────────────────────────────────────

	isRunning(taskId: number): boolean {
		const ctrl = this.taskControls.get(taskId);
		return Boolean(ctrl && !ctrl.stopped);
	}

	isPaused(taskId: number): boolean {
		return Boolean(this.taskControls.get(taskId)?.paused);
	}

	pauseTask(taskId: number): boolean {
		const ctrl = this.taskControls.get(taskId);
		if (!ctrl || ctrl.stopped || ctrl.paused) return false;
		ctrl.paused = true;
		this.store.updateTaskStatus(taskId, "paused");
		this.flushLiveStatus(taskId, "paused");
		this.emit("task_paused", taskId, `Task #${taskId} paused (waiting between tool calls / rounds)`);
		return true;
	}

	resumeTask(taskId: number): boolean {
		const ctrl = this.taskControls.get(taskId);
		if (!ctrl || ctrl.stopped || !ctrl.paused) return false;
		ctrl.paused = false;
		this.store.updateTaskStatus(taskId, "running");
		const waiters = ctrl.resumeResolvers.splice(0, ctrl.resumeResolvers.length);
		for (const resolve of waiters) resolve();
		this.flushLiveStatus(taskId, "running");
		this.emit("task_resumed", taskId, `Task #${taskId} resumed`);
		return true;
	}

	stopTask(taskId: number): boolean {
		const ctrl = this.taskControls.get(taskId);
		if (!ctrl || ctrl.stopped) return false;
		ctrl.stopped = true;
		ctrl.paused = false;
		const waiters = ctrl.resumeResolvers.splice(0, ctrl.resumeResolvers.length);
		for (const resolve of waiters) resolve();
		ctrl.activePlanner?.abort();
		for (const [intentId, worker] of this.activeWorkers.entries()) {
			const node = this.store.getExplorationNode(intentId);
			if (node && node.taskId === taskId) {
				worker.abort();
				this.store.updateExplorationNode(intentId, { state: "stopped", blockedReason: "task stopped by operator" });
			}
		}
		this.store.updateTaskStatus(taskId, "stopped");
		this.flushLiveStatus(taskId, "stopped");
		this.emit("task_stopped", taskId, `Task #${taskId} stopped by operator`);
		return true;
	}

	private async waitIfPaused(taskId: number): Promise<boolean> {
		const ctrl = this.taskControls.get(taskId);
		if (!ctrl) return true;
		if (ctrl.stopped) return false;
		if (!ctrl.paused) return true;
		await new Promise<void>((resolve) => {
			ctrl.resumeResolvers.push(resolve);
		});
		return !ctrl.stopped;
	}

	private recordAgentUsage(taskId: number, intentId: number | null, role: string, model: Model<Api>, agent: Agent): void {
		let inputTokens = 0;
		let outputTokens = 0;
		let cacheReadTokens = 0;
		let costUsd = 0;
		for (const msg of agent.state.messages) {
			if (msg.role === "assistant" && "usage" in msg && msg.usage) {
				inputTokens += msg.usage.input ?? 0;
				outputTokens += msg.usage.output ?? 0;
				cacheReadTokens += msg.usage.cacheRead ?? 0;
				costUsd += msg.usage.cost?.total ?? 0;
			}
		}
		if (inputTokens > 0 || outputTokens > 0) {
			this.pool.recordUsage({
				taskId,
				intentId,
				role,
				model,
				inputTokens,
				outputTokens,
				cacheReadTokens,
				costUsd,
			});
		}
	}

	private createGuardedAgent(input: {
		taskId: number;
		intentId?: number | null;
		role: string;
		systemPrompt: string;
		tools: AgentTool<any>[];
		model: Model<Api>;
		apiKey?: string;
	}): Agent {
		let turn = 0;
		let steeredWrapUp = false;
		let lastToolSig = "";
		let repeatCount = 0;
		const toolStartTimes = new Map<string, number>();
		const taskRec = this.store.getTask(input.taskId);
		const agentStartMs = Date.now();
		const workerRunTimeoutMs = (this.taskControls.get(input.taskId)?.workerTimeoutSec ?? 600) * 1000;
		const configuredTurns = taskRec?.maxTurns ?? 0;
		const isPlanner = input.intentId == null && input.role.startsWith("planner-");
		const unlimitedWorkerTurns = !isPlanner && configuredTurns === 0; // Pojun default: max_turns = 0 (unlimited)
		const maxToolCalls = isPlanner
			? 12
			: unlimitedWorkerTurns
				? Number.MAX_SAFE_INTEGER
				: Math.max(4, configuredTurns);
		const REPORTING_TOOLS = new Set(["report_finding", "record_fact", "save_evidence", "insert_assets"]);
		const PLANNER_WRAPUP_TOOLS = new Set(["add_intent", "prove_goal", "goal_met"]);
		const agent = new Agent({
			streamFn: this.streamFn,
			transformContext: async (msgs) => compactAgentMessages(msgs),
			getApiKey: input.apiKey ? () => input.apiKey : undefined,
			toolExecution: "parallel",
			initialState: {
				systemPrompt: input.systemPrompt,
				model: input.model,
				tools: input.tools,
			},
			beforeToolCall: async (ctx: BeforeToolCallContext) => {
				const shouldContinue = await this.waitIfPaused(input.taskId);
				if (!shouldContinue) {
					return { block: true, reason: "Task stopped by operator", terminate: true };
				}
				const exemptTools = isPlanner ? PLANNER_WRAPUP_TOOLS : REPORTING_TOOLS;
				const elapsedMs = Date.now() - agentStartMs;
				if (!isPlanner && elapsedMs >= workerRunTimeoutMs && !exemptTools.has(ctx.toolCall.name)) {
					return {
						block: true,
						reason: `Worker wall-clock budget (${Math.round(workerRunTimeoutMs / 1000)}s) reached. Immediately call report_finding/record_fact for verified discoveries and conclude.`,
						terminate: elapsedMs >= workerRunTimeoutMs + 60_000,
					};
				}
				if (turn >= maxToolCalls && !exemptTools.has(ctx.toolCall.name)) {
					return {
						block: true,
						reason: isPlanner
							? `Planner inspection budget (${maxToolCalls}) reached. Immediately call add_intent or goal_met and conclude.`
							: `Worker turn budget (${maxToolCalls}) reached. Immediately call report_finding/record_fact for any verified vulnerabilities or conclude your summary now.`,
						terminate: turn >= maxToolCalls + 3,
					};
				}
				if (!unlimitedWorkerTurns && turn >= maxToolCalls + 4) {
					return { block: true, reason: "Hard turn limit reached; concluding worker.", terminate: true };
				}
				const decision = await this.intercept.evaluate({
					taskId: input.taskId,
					intentId: input.intentId ?? null,
					toolName: ctx.toolCall.name,
					toolArgs: ctx.args,
					targetUrlOrHost: extractTargetFromArgs(ctx.args),
				});
				if (!decision.allowed) {
					this.emit("intercept_blocked", input.taskId, `Blocked ${ctx.toolCall.name}: ${decision.reason}`, {
						intentId: input.intentId ?? undefined,
						data: decision,
					});
					return { block: true, reason: decision.reason };
				}
				toolStartTimes.set(ctx.toolCall.id ?? `${ctx.toolCall.name}:${turn}`, Date.now());
				return undefined;
			},
			afterToolCall: async (ctx) => {
				turn++;
				const startKey = ctx.toolCall.id ?? `${ctx.toolCall.name}:${turn - 1}`;
				const startedAt = toolStartTimes.get(startKey);
				toolStartTimes.delete(startKey);
				const durationMs = startedAt ? Math.max(0, Date.now() - startedAt) : 0;
				const serializedArgs = (() => {
					try {
						return JSON.stringify(ctx.args ?? {});
					} catch {
						return String(ctx.args ?? "");
					}
				})();
				const toolSig = `${ctx.toolCall.name}:${serializedArgs}`;
				if (toolSig === lastToolSig) {
					repeatCount++;
				} else {
					lastToolSig = toolSig;
					repeatCount = 1;
				}
				const outText = ctx.result.content
					.map((c) => (c.type === "text" ? c.text : "[image]"))
					.join("\n")
					.slice(0, 16_000);
				this.emit(
					"tool_call",
					input.taskId,
					`${input.role} → ${ctx.toolCall.name}${ctx.isError ? " [ERR]" : ""}`,
					{ intentId: input.intentId ?? undefined },
				);
				if (input.intentId != null) {
					this.store.addWorkerTrace({
						taskId: input.taskId,
						intentId: input.intentId,
						workerId: input.role,
						turn,
						toolName: ctx.toolCall.name,
						toolArgs: maskSecrets(serializedArgs).slice(0, 4096),
						toolOutput: maskSecrets(outText),
						isError: ctx.isError,
						durationMs,
					});
				}
				if (repeatCount >= 3 && input.intentId != null) {
					repeatCount = 0;
					agent.steer({
						role: "user",
						content: [
							{
								type: "text",
								text: `Anti-loop pacing notice: you repeated ${ctx.toolCall.name} with identical arguments 3 times. Pivot to a new angle, record_fact/report_finding with what you have, or conclude.`,
							},
						],
						timestamp: Date.now(),
					});
				}
				const nearTurnCap = !unlimitedWorkerTurns && turn >= Math.max(2, maxToolCalls - 3);
				const nearTimeCap = !isPlanner && Date.now() - agentStartMs >= workerRunTimeoutMs * 0.85;
				if (!steeredWrapUp && input.intentId != null && (nearTurnCap || nearTimeCap)) {
					steeredWrapUp = true;
					agent.steer({
						role: "user",
						content: [
							{
								type: "text",
								text: nearTimeCap
									? `Wall-clock budget notice: ~${Math.max(15, Math.round((workerRunTimeoutMs - (Date.now() - agentStartMs)) / 1000))}s remaining for this intent. Immediately call report_finding for every verified vulnerability and record_fact for key discoveries, then conclude.`
									: `Turn budget notice: ${Math.max(1, maxToolCalls - turn)} exploration tool calls remaining. Immediately call report_finding for every verified vulnerability and record_fact for key discoveries, then conclude.`,
							},
						],
						timestamp: Date.now(),
					});
				}
				return undefined;
			},
		});
		const ctrl = this.taskControls.get(input.taskId);
		if (ctrl) {
			const agentStartedMs = Date.now();
			const status: LiveAgentStatus = {
				role: input.role,
				intentId: input.intentId ?? null,
				phase: "thinking",
				currentTool: "",
				toolStartedAt: null,
				tokensGenerated: 0,
				tokensPerSec: 0,
				lastSnippet: "",
				updatedAt: new Date().toISOString(),
			};
			ctrl.agents.set(input.role, status);
			let lastFlush = 0;
			agent.subscribe((ev) => {
				if (ev.type === "message_update") {
					const ae = ev.assistantMessageEvent;
					if (ae.type === "prompt_progress") {
						const p = ae.progress;
						const pct = p.total > 0 ? Math.floor((Math.min(p.processed, p.total) * 100) / p.total) : 0;
						status.phase = "thinking";
						status.lastSnippet = `Prefilling ${pct}% (${p.processed}/${p.total}${p.cache > 0 ? `, ${p.cache} cached` : ""})`;
						status.updatedAt = new Date().toISOString();
					} else if (ae.type === "text_delta" || ae.type === "thinking_delta") {
						const estTok = Math.max(1, Math.ceil(ae.delta.length / 4));
						status.phase = ae.type === "thinking_delta" ? "thinking" : "streaming";
						status.tokensGenerated += estTok;
						ctrl.totalTokensGenerated += estTok;
						const elapsed = Math.max(0.25, (Date.now() - agentStartedMs) / 1000);
						status.tokensPerSec = Math.round((status.tokensGenerated / elapsed) * 10) / 10;
						if (ae.type === "text_delta") {
							status.lastSnippet = (status.lastSnippet + ae.delta).replace(/\s+/g, " ").slice(-80);
						}
						status.updatedAt = new Date().toISOString();
					}
				} else if (ev.type === "tool_execution_start") {
					status.phase = "tool";
					status.currentTool = ev.toolName;
					status.toolStartedAt = Date.now();
					status.updatedAt = new Date().toISOString();
				} else if (ev.type === "tool_execution_end") {
					status.phase = "thinking";
					status.currentTool = "";
					status.toolStartedAt = null;
					status.updatedAt = new Date().toISOString();
				} else if (ev.type === "agent_end") {
					ctrl.agents.delete(input.role);
				}
				const now = Date.now();
				if (now - lastFlush >= 350 || ev.type === "tool_execution_start" || ev.type === "agent_end") {
					lastFlush = now;
					this.flushLiveStatus(input.taskId);
				}
			});
			this.flushLiveStatus(input.taskId);
		}
		return agent;
	}

	createToolSet(
		taskId: number,
		intentId?: number | null,
		workerId?: string,
		extraCallbacks?: Partial<Pick<TenguToolContext, "onStartEngagement" | "onPauseEngagement" | "onResumeEngagement" | "onStopEngagement" | "onTaskChanged" | "onRenderCard">>,
	): TenguToolSet {
		const runDir = join(this.workspaceDir, `task-${taskId}`);
		mkdirSync(runDir, { recursive: true });
		const scripts = new ScriptWorkspace(join(runDir, "scripts"));
		const curatorEndpoint = this.pool.select();
		const findingCurator = curatorEndpoint
			? createLlmFindingCurator({ model: curatorEndpoint.model, apiKey: curatorEndpoint.apiKey })
			: undefined;
		return new TenguToolSet({
			store: this.store,
			evidence: this.evidence,
			listeners: this.listeners,
			jobs: this.jobs,
			scripts,
			vulnIntel: this.vulnIntel,
			taskId,
			intentId,
			workerId,
			runDir,
			onKillWork: (id) => this.killWork(id),
			onSteerWork: (id, msg) => this.steerWork(id, msg),
			onConfigureRuntime: (tid, patch) => this.configureRunningTask(tid, patch),
			findingCurator,
			onFindingRecorded: (finding, merged, reason) => {
				this.emit(
					"finding_reported",
					taskId,
					merged
						? `Curator merged into Finding #${finding.id} [${finding.severity.toUpperCase()}] ${finding.title}${reason ? ` (${reason})` : ""}`
						: `Recorded Finding #${finding.id} [${finding.severity.toUpperCase()}] ${finding.title}`,
					{ intentId: intentId ?? undefined, data: { findingId: finding.id, merged } },
				);
				// Broadcast live sync to all other running sibling workers so they don't duplicate effort
				for (const [otherIntentId, otherWorker] of this.activeWorkers.entries()) {
					if (otherIntentId === intentId) continue;
					otherWorker.steer({
						role: "user",
						content: [
							{
								type: "text",
								text: `[Live Sync] A sibling worker just confirmed Finding #${finding.id} [${finding.severity.toUpperCase()}] (${finding.vulnClass}): ${finding.title}. Do NOT re-test or re-file this issue; focus on untested endpoints/classes.`,
							},
						],
						timestamp: Date.now(),
					});
				}
			},
			onAssetsInserted: (inserted) => {
				if (!this.honeypotPreflightEnabled || inserted.length === 0) return;
				void this.honeypotManager
					.scheduleLazyAssessment(this.store, taskId, inserted, {
						...this.buildHoneypotCallbacks(taskId),
						perHostBudgetMs: 15_000,
					})
					.catch(() => {});
			},
			extraTools: this.extraTools,
			customSkillsDir: this.customSkillsDir,
			httpAutoProbe: this.httpAutoProbe,
			...extraCallbacks,
		});
	}

	killWork(intentId: number): boolean {
		const worker = this.activeWorkers.get(intentId);
		if (!worker) return false;
		worker.abort();
		this.store.updateExplorationNode(intentId, { state: "stopped", blockedReason: "killed by planner" });
		return true;
	}

	steerWork(intentId: number, message: string): boolean {
		const worker = this.activeWorkers.get(intentId);
		if (!worker) return false;
		worker.steer({
			role: "user",
			content: [{ type: "text", text: `[Planner Course Correction] ${message}` }],
			timestamp: Date.now(),
		});
		return true;
	}

	private buildHoneypotCallbacks(taskId: number): HoneypotRunCallbacks {
		const endpoint = this.pool.select();
		const llmAssess = endpoint
			? createLlmHoneypotAssessor({ model: endpoint.model, apiKey: endpoint.apiKey, timeoutMs: 8_000 })
			: undefined;
		return {
			llmAssess,
			isCancelled: () => {
				const ctrl = this.taskControls.get(taskId);
				return Boolean(ctrl?.stopped);
			},
			onFindingRecorded: (finding) => {
				this.emit(
					"finding_reported",
					taskId,
					`Recorded Finding #${finding.id} [${finding.severity.toUpperCase()}] ${finding.title}`,
					{ data: { findingId: finding.id, merged: false, vulnClass: "honeypot" } },
				);
			},
			onSuspiciousAssessment: (assessment, finding) => {
				const guidance = assessment.routeGuidance[0] ?? "Expect deceptive/static replies and verify independently.";
				const steerText = `[Honeypot Advisory] Host ${assessment.host} rated ${assessment.verdict} (score ${assessment.score.toFixed(2)}, conf ${assessment.confidence.toFixed(2)})${finding ? ` — Finding #${finding.id}` : ""}. ${guidance}`;
				for (const worker of this.activeWorkers.values()) {
					worker.steer({
						role: "user",
						content: [{ type: "text", text: steerText }],
						timestamp: Date.now(),
					});
				}
				if (assessment.verdict === "likely-honeypot" || (finding && finding.severity !== "info" && finding.severity !== "low")) {
					void this.notifier
						.dispatch({
							type: "finding_created",
							severity: finding?.severity ?? "medium",
							title: `Honeypot awareness: ${assessment.host} (${assessment.verdict})`,
							body: `${steerText}\n${assessment.evidence.slice(0, 3).join("; ")}`,
							taskId,
							metadata: { host: assessment.host, score: assessment.score, verdict: assessment.verdict },
						})
						.catch(() => {});
				}
			},
		};
	}

	/**
	 * Fast deterministic pre-Round-1 recon bootstrap (<5s): fetches target homepage,
	 * robots.txt, sitemap.xml, and top prioritized <script src> bundles (e.g. main.js)
	 * to seed the Asset Graph before planner-r1 launches attack workers.
	 */
	private async bootstrapInitialRecon(taskId: number): Promise<void> {
		const assets = this.store.listAssets({ taskId });
		if (assets.length === 0 || assets.length > 8) return;
		const rootAssets = assets.filter((a) => /^https?:\/\//i.test(a.value)).slice(0, 6);
		if (rootAssets.length === 0) return;

		const scopeRules = this.store.listTaskScope(taskId);
		const inScope = (url: string) => scopeRules.length === 0 || checkTargetScope(url, scopeRules).inScope;

		const fetchQuick = async (url: string, timeoutMs = 4000): Promise<string> => {
			try {
				const ac = new AbortController();
				const t = setTimeout(() => ac.abort(), timeoutMs);
				t.unref?.();
				const res = await fetch(url, { signal: ac.signal, redirect: "follow" });
				clearTimeout(t);
				if (res.status >= 200 && res.status < 400) {
					return (await res.text()).slice(0, 3_000_000);
				}
			} catch {
				// best effort
			}
			return "";
		};

		try {
			const discovered = new Set<string>();
			await Promise.all(
				rootAssets.map(async (rootAsset) => {
					if (!inScope(rootAsset.value)) return;
					const baseUrl = new URL(rootAsset.value);
					const html = await fetchQuick(baseUrl.href, 5000);
					if (!html) return;

					for (const ep of auditJavaScriptSource(html).endpoints) {
						const full = ep.startsWith("/") ? `${baseUrl.origin}${ep}` : ep;
						if (inScope(full)) discovered.add(full);
					}

					const scriptUrls = new Set<string>();
					for (const m of html.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)) {
						try {
							const resolved = new URL(m[1], baseUrl);
							if (resolved.origin === baseUrl.origin && inScope(resolved.href)) {
								scriptUrls.add(resolved.href);
							}
						} catch {
							// ignore
						}
					}
					const scoreScript = (u: string) => {
						const l = u.toLowerCase();
						if (/\b(main|app|bundle|index)[^/]*\.m?js/.test(l)) return 0;
						if (/chunk|routes|api/.test(l)) return 1;
						if (/polyfill|runtime|vendor/.test(l)) return 3;
						return 2;
					};
					const scripts = [...scriptUrls].sort((a, b) => scoreScript(a) - scoreScript(b)).slice(0, 3);
					await Promise.all([
						...scripts.map(async (sUrl) => {
							const js = await fetchQuick(sUrl, 5000);
							if (!js) return;
							for (const ep of auditJavaScriptSource(js).endpoints) {
								const full = ep.startsWith("/") ? `${baseUrl.origin}${ep}` : ep;
								if (inScope(full)) discovered.add(full);
							}
						}),
						(async () => {
							const robots = await fetchQuick(`${baseUrl.origin}/robots.txt`, 3000);
							for (const m of robots.matchAll(/(?:Disallow|Allow):\s*(\/[^\s#]+)/gi)) {
								const full = `${baseUrl.origin}${m[1]}`;
								if (inScope(full)) discovered.add(full);
							}
						})(),
					]);
				}),
			);

			const toInsert = [...discovered].slice(0, 150);
			if (toInsert.length > 0) {
				const inserted = this.store.upsertAssets(
					toInsert.map((ep) => ({
						taskId,
						kind: "endpoint" as const,
						value: ep,
						label: "bootstrap_recon",
						source: "bootstrap_recon",
					})),
				);
				this.emit("info", taskId, `Pre-Round-1 bootstrap discovered ${inserted.length} endpoints across ${rootAssets.length} target(s)`);
			}
		} catch {
			// best effort; never block task startup
		}
	}

	async runTask(taskId: number, options?: { maxRounds?: number }): Promise<Task> {
		const task = this.store.getTask(taskId);
		if (!task) throw new Error(`Task #${taskId} not found`);

		this.intercept.seedBuiltinRules();
		const maxRoundsInit = options?.maxRounds !== undefined ? Math.max(0, Math.min(50, Math.round(options.maxRounds))) : 0;
		const firstEp = this.pool.listEndpoints()[0];
		const ctrl: TaskRunControl = {
			paused: false,
			stopped: false,
			resumeResolvers: [],
			activePlanner: null,
			round: 0,
			maxRounds: maxRoundsInit,
			workerTimeoutSec: 600,
			intentQueueLimit: 8,
			model: firstEp ? `${firstEp.model.provider}/${firstEp.model.id}` : "unknown",
			startedAt: new Date().toISOString(),
			startedMs: Date.now(),
			totalTokensGenerated: 0,
			agents: new Map(),
		};
		this.taskControls.set(taskId, ctrl);
		this.runNarratives.set(taskId, { runtimeConfigHistory: [], agentStatements: [] });
		this.flushLiveStatus(taskId, "running");
		this.store.updateTaskStatus(taskId, "running");
		this.emit("task_started", taskId, `Started autonomous task #${taskId}: ${task.name}`);

		const HARD_MAX_ROUNDS = 50;
		let idleRounds = 0;
		let lowNoveltyRounds = 0;
		let prevGraphCounts = {
			facts: this.store.listExplorationNodes({ taskId, kind: "fact", limit: 1 }).total,
			findings: this.store.listFindings(taskId).length,
			assets: this.store.listAssets({ taskId }).length,
		};
		let activeEndpointId: string | null = null;
		let runFinished = false;
		const inFlight = new Map<number, { summary: string; promise: Promise<void> }>();

		const fillWorkerSlots = () => {
			const freshTask = this.store.getTask(taskId) ?? task;
			const maxWorkers = Math.max(1, freshTask.maxWorkers);
			while (!ctrl.stopped && !ctrl.paused && inFlight.size < maxWorkers) {
				const openIntents = this.store
					.listExplorationNodes({ taskId, kind: "intent", state: "open", limit: Math.max(maxWorkers * 3, 12) })
					.nodes.filter((n) => !inFlight.has(n.id))
					.sort((a, b) => {
						const pa = Number((a.payload as Record<string, unknown>)?.priority ?? 5);
						const pb = Number((b.payload as Record<string, unknown>)?.priority ?? 5);
						return pb - pa || a.id - b.id;
					});
				const next = openIntents[0];
				if (!next) break;
				const siblings = [...inFlight.entries()].map(([id, v]) => ({ id, summary: v.summary }));
				const promise = this.runWorkerForIntent(freshTask, next.id, next.summary, siblings).finally(() => {
					inFlight.delete(next.id);
				});
				inFlight.set(next.id, { summary: next.summary, promise });
			}
		};

		try {
			await this.bootstrapInitialRecon(taskId);
			if (this.honeypotPreflightEnabled) {
				const cb = this.buildHoneypotCallbacks(taskId);
				void this.honeypotManager
					.runPreflight(this.store, taskId, {
						...cb,
						isCancelled: () => runFinished || Boolean(cb.isCancelled?.()),
						totalBudgetMs: 30_000,
						perHostBudgetMs: 15_000,
					})
					.catch(() => {});
			}
			for (let round = 1; round <= HARD_MAX_ROUNDS; round++) {
				if (ctrl.maxRounds > 0 && round > ctrl.maxRounds) break;
				if (!(await this.waitIfPaused(taskId))) break;
				const freshTask = this.store.getTask(taskId) ?? task;

				const endpoint = this.pool.select();
				if (!endpoint) throw new Error("No LLM endpoint configured in LlmPool");
				activeEndpointId = endpoint.id;

				ctrl.round = round;
				ctrl.model = `${endpoint.model.provider}/${endpoint.model.id}`;
				this.flushLiveStatus(taskId, "running");
				const roundLabel = ctrl.maxRounds > 0 ? `${round}/${ctrl.maxRounds}` : `${round}/auto`;
				this.emit("planner_round", taskId, `Planner round ${roundLabel} using ${endpoint.model.id}`);
				const plannerTools = this.createToolSet(taskId, null, `planner-r${round}`);
				const planner = this.createGuardedAgent({
					taskId,
					role: `planner-r${round}`,
					systemPrompt: buildPlannerPrompt(freshTask, {
						honeypotBlock: buildHoneypotPromptBlock(this.store, taskId),
					}),
					tools: plannerTools.plannerTools(),
					model: endpoint.model,
					apiKey: endpoint.apiKey,
				});
				ctrl.activePlanner = planner;

				const cov = this.store.getAssetCoverage(taskId);
				const findings = this.store.listFindings(taskId);
				const findingsNoEvidence = findings.filter((f) => f.evidenceIds.length === 0).length;
				const highCritCount = findings.filter((f) => f.severity === "high" || f.severity === "critical").length;
				const authProfiles = this.store.listAuthProfiles(taskId);
				const nudges: string[] = [...buildHoneypotNudges(this.store, taskId)];
				if (freshTask.coverageEnabled && cov.untested > 0) {
					nudges.push(`Coverage nudge: ${cov.untested}/${cov.total} assets are still untested.`);
				}
				if (round >= 2 && authProfiles.length === 0) {
					nudges.push(
						"Auth/Access-Control nudge: 0 authenticated sessions recorded yet — dispatch an intent to establish test accounts (`session_login`) and verify cross-role authorization (`auth_request`, `diff_responses`).",
					);
				}
				if (round >= 2 && highCritCount === 0) {
					nudges.push(
						"Depth nudge: 0 high/critical findings verified yet — prioritize authentication, authorization (BOLA/IDOR/privilege escalation), injection (SQL/NoSQL/template/XXE), and sensitive file/API exposure over cosmetic low/info items.",
					);
				}
				if (findingsNoEvidence > 0) {
					nudges.push(`Evidence nudge: ${findingsNoEvidence} finding(s) lack saved evidence artifacts.`);
				}
				if (lowNoveltyRounds >= 1) {
					nudges.push(
						`Pacing notice: previous ${lowNoveltyRounds} round(s) produced no new facts, findings, or assets. Pivot to untested surfaces or call goal_met if objectives are satisfied.`,
					);
				}
				const ov = this.store.getGraphOverview(taskId);
				const allFacts = this.store.listExplorationNodes({ taskId, kind: "fact", limit: 100 }).nodes;
				const allDoneIntentNodes = this.store
					.listExplorationNodes({ taskId, kind: "intent", limit: 100 })
					.nodes.filter((i) => i.state !== "open" && i.state !== "running");
				const coldDigests = buildColdDigest(allFacts, allDoneIntentNodes, 12, 8);
				const openList = ov.intents.filter((i) => i.state === "open");
				const runningList = ov.intents.filter((i) => i.state === "running");
				const coveredDims = new Set<string>();
				for (const i of ov.intents) {
					const node = this.store.getExplorationNode(i.id);
					const pd = normalizeDimension(String((node?.payload as Record<string, unknown>)?.dimension ?? ""));
					coveredDims.add(pd || inferDimension(i.summary));
				}
				const allCoreDims = Object.values(AttackDimensions).filter((d) => d !== "lateral");
				const matrixCoverage = {
					covered: allCoreDims.filter((d) => coveredDims.has(d)),
					untouched: allCoreDims.filter((d) => !coveredDims.has(d)),
				};
				const allTaskAssets = this.store.listAssets({ taskId });
				const hostCovMap = new Map<string, { total: number; tested: number; untested: number }>();
				for (const a of allTaskAssets) {
					let host = "";
					if (/^https?:\/\//i.test(a.value)) {
						try {
							host = new URL(a.value).host;
						} catch {
							// ignore
						}
					}
					if (!host) continue;
					const cur = hostCovMap.get(host) ?? { total: 0, tested: 0, untested: 0 };
					cur.total++;
					if (a.tested) cur.tested++;
					else cur.untested++;
					hostCovMap.set(host, cur);
				}
				const coverageByHost = hostCovMap.size > 1 ? Object.fromEntries(hostCovMap.entries()) : undefined;
				const maxQueue = ctrl.intentQueueLimit;
				const pacingBlock = renderPacingGuidance(maxQueue, freshTask.maxWorkers, openList.length + runningList.length);
				const hygieneBlock = renderBacklogHygiene(this.store, taskId, 15);
				const elapsedMin = Math.round(((Date.now() - ctrl.startedMs) / 60_000) * 10) / 10;
				const coreUntouched = matrixCoverage.untouched.filter((d) =>
					["rce", "upload", "injection", "authz", "cred-reuse", "ssrf"].includes(d),
				);
				if (ctrl.maxRounds > 0 && round >= ctrl.maxRounds - 1 && (cov.untested > 0 || coreUntouched.length > 0)) {
					nudges.push(
						`[SYSTEM RUNTIME ADVISORY] Approaching round limit (${round}/${ctrl.maxRounds}) with ${cov.untested}/${cov.total} assets untested and core dimensions untouched (${coreUntouched.join(", ") || "none"}). You may call configure_task({ max_rounds: ${Math.min(50, ctrl.maxRounds + 6)}, reason: "..." }) or set max_rounds=0 (adaptive) to continue auditing.`,
					);
				}
				if (allTaskAssets.length >= 35 && freshTask.maxWorkers < 4 && (cov.untested > 15 || coreUntouched.length >= 3)) {
					nudges.push(
						`[SYSTEM RUNTIME ADVISORY] Large attack surface (${allTaskAssets.length} assets, ${cov.untested} untested) with only max_workers=${freshTask.maxWorkers}. You may call configure_task({ max_workers: 4, intent_queue_limit: 12, reason: "..." }) to increase parallel throughput.`,
					);
				}
				const compactOverview = JSON.stringify(
					{
						runtime: {
							round,
							max_rounds: ctrl.maxRounds,
							adaptive_rounds: ctrl.maxRounds === 0,
							max_workers: freshTask.maxWorkers,
							max_turns: freshTask.maxTurns,
							worker_timeout_sec: ctrl.workerTimeoutSec,
							intent_queue_limit: ctrl.intentQueueLimit,
							elapsed_min: elapsedMin,
						},
						coverage: ov.coverage,
						...(coverageByHost ? { coverageByHost } : {}),
						matrixCoverage,
						goals: ov.goals.map((g) => ({ id: g.id, state: g.state, summary: g.summary })),
						constraints: ov.constraints,
						authProfiles: ov.authProfiles,
						openIntents: openList.map((i) => ({ id: i.id, summary: i.summary })),
						runningIntents: runningList.map((i) => ({ id: i.id, summary: i.summary })),
						recentDoneIntents: ov.intents
							.filter((i) => i.state !== "open" && i.state !== "running")
							.slice(0, 8)
							.map((i) => ({ id: i.id, state: i.state, blockedReason: i.blockedReason, yields: i.yields, summary: i.summary.slice(0, 140) })),
						findings: ov.findings.map((f) => ({ id: f.id, severity: f.severity, vulnClass: f.vulnClass, title: f.title, evidenceIds: f.evidenceIds })),
						recentFacts: ov.recentFacts.slice(0, 12).map((f) => ({ id: f.id, summary: f.summary.slice(0, 180) })),
						...(coldDigests ? { coldDigests } : {}),
					},
					null,
					2,
				);
				try {
					const plannerPromptText = [
						`Round ${roundLabel}: Review the pre-fetched Graph Overview & live runtime telemetry below, check the 10-class Vulnerability Coverage Matrix for gaps, self-configure runtime settings via configure_task if surface/coverage demands it, dispatch non-overlapping high-impact intents via add_intent, or prove/complete goals.`,
						nudges.length ? `\nNudges:\n- ${nudges.join("\n- ")}` : "",
						`\n${pacingBlock}`,
						hygieneBlock ? `\n${hygieneBlock}` : "",
						`\n## Pre-Fetched Graph Overview\n\`\`\`json\n${compactOverview}\n\`\`\``,
					]
						.filter(Boolean)
						.join("\n");
					await promptWithRetry(
						planner,
						plannerPromptText,
						() => ctrl.stopped,
						(attempt, delayMs, errMsg) =>
							this.emit("info", taskId, `Planner round ${round} transient LLM error (retry ${attempt}/3 in ${delayMs}ms): ${errMsg}`),
					);
					if (planner.state.errorMessage && !ctrl.stopped) {
						throw new Error(`LLM error (${endpoint.model.provider}/${endpoint.model.id}): ${planner.state.errorMessage}`);
					}
					const lastAssistant = [...planner.state.messages].reverse().find((m) => (m as { role?: string }).role === "assistant") as
						| { content?: Array<{ type?: string; text?: string }> }
						| undefined;
					const statementText = (lastAssistant?.content ?? [])
						.filter((c) => c.type === "text" && typeof c.text === "string")
						.map((c) => c.text!.trim())
						.filter(Boolean)
						.join("\n")
						.trim();
					if (statementText) {
						const narrative = this.runNarratives.get(taskId) ?? { runtimeConfigHistory: [], agentStatements: [] };
						narrative.agentStatements.push({
							timestamp: new Date().toISOString(),
							round,
							role: `planner-r${round}`,
							text: statementText,
						});
						this.runNarratives.set(taskId, narrative);
						this.emit("planner_statement", taskId, `Round ${round}: ${statementText}`, {
							data: { round, role: `planner-r${round}`, text: statementText },
						});
					}
				} finally {
					ctrl.activePlanner = null;
					ctrl.agents.delete(`planner-r${round}`);
					this.recordAgentUsage(taskId, null, `planner-r${round}`, endpoint.model, planner);
				}
				this.pool.markSuccess(endpoint.id);
				activeEndpointId = null;

				if (ctrl.stopped) break;

				if (plannerTools.goalMet) {
					if (inFlight.size > 0) {
						for (const id of inFlight.keys()) this.killWork(id);
						await Promise.allSettled([...inFlight.values()].map((v) => v.promise));
					}
					this.store.updateTaskStatus(taskId, "completed");
					this.flushLiveStatus(taskId, "completed");
					this.emit("task_completed", taskId, `Task completed: ${plannerTools.goalMetReason}`);
					await this.notifier.dispatch({
						type: "task_completed",
						severity: "info",
						title: `Tengu Task #${taskId} Completed`,
						body: plannerTools.goalMetReason,
						taskId,
					});
					return this.store.getTask(taskId)!;
				}

				if (!(await this.waitIfPaused(taskId))) break;

				// Continuously saturate all worker slots from priority queue (Pojun event-driven pool)
				fillWorkerSlots();

				if (inFlight.size === 0) {
					idleRounds++;
					if (idleRounds >= 2) break;
					continue;
				}
				idleRounds = 0;

				const hasMoreRounds = ctrl.maxRounds === 0 ? round < HARD_MAX_ROUNDS : round < ctrl.maxRounds;
				if (hasMoreRounds) {
					// Reactive wakeup: wait for ANY worker to complete, immediately refill its slot, then wake Planner
					await Promise.race([...inFlight.values()].map((v) => v.promise));
					if (ctrl.stopped) break;
					fillWorkerSlots();
				} else {
					// Final round: drain all in-flight workers cleanly (and pick up any remaining high-priority auto-chains once)
					await Promise.allSettled([...inFlight.values()].map((v) => v.promise));
					if (!ctrl.stopped) {
						fillWorkerSlots();
						if (inFlight.size > 0) {
							await Promise.allSettled([...inFlight.values()].map((v) => v.promise));
						}
					}
				}
				if (ctrl.stopped) break;

				// Track graph novelty for anti-loop pacing
				const curCounts = {
					facts: this.store.listExplorationNodes({ taskId, kind: "fact", limit: 1 }).total,
					findings: this.store.listFindings(taskId).length,
					assets: this.store.listAssets({ taskId }).length,
				};
				const gainedNovelty =
					curCounts.facts > prevGraphCounts.facts ||
					curCounts.findings > prevGraphCounts.findings ||
					curCounts.assets > prevGraphCounts.assets;
				prevGraphCounts = curCounts;
				lowNoveltyRounds = gainedNovelty ? 0 : lowNoveltyRounds + 1;
				if (lowNoveltyRounds >= 3) {
					this.emit("info", taskId, `Low-novelty pacing stop after ${lowNoveltyRounds} rounds with no new facts/findings/assets.`);
					break;
				}
			}

			if (inFlight.size > 0) {
				await Promise.allSettled([...inFlight.values()].map((v) => v.promise));
			}

			if (!ctrl.stopped) {
				this.store.updateTaskStatus(taskId, "completed");
				this.flushLiveStatus(taskId, "completed");
				this.emit("task_completed", taskId, `Task #${taskId} finished all scheduled rounds.`);
			}
			return this.store.getTask(taskId)!;
		} catch (err) {
			if (ctrl.stopped) {
				return this.store.getTask(taskId)!;
			}
			const msg = err instanceof Error ? err.message : String(err);
			if (activeEndpointId) this.pool.markFailure(activeEndpointId, msg);
			this.store.updateTaskStatus(taskId, "failed");
			this.flushLiveStatus(taskId, "failed");
			this.emit("error", taskId, msg);
			throw err;
		} finally {
			runFinished = true;
			this.honeypotManager.clearTask(taskId);
			this.taskControls.delete(taskId);
			if (this.taskControls.size === 0) {
				this.jobs.stopAll();
				await this.listeners.stopAll();
			}
		}
	}

	private async runWorkerForIntent(
		task: Task,
		intentId: number,
		summary: string,
		siblingIntents: Array<{ id: number; summary: string }> = [],
	): Promise<void> {
		if (!(await this.waitIfPaused(task.id))) return;
		const endpoint = this.pool.select();
		if (!endpoint) throw new Error("No LLM endpoint available for worker");

		const workerId = `worker-${intentId}`;
		const intentNode = this.store.getExplorationNode(intentId);
		const intentPayload = (intentNode?.payload ?? {}) as Record<string, unknown>;
		this.store.updateExplorationNode(intentId, { state: "running", workerId });
		this.emit("worker_started", task.id, `Worker ${workerId} claimed intent #${intentId}: ${summary}`, { intentId });

		const startMs = Date.now();
		const toolSet = this.createToolSet(task.id, intentId, workerId);
		const existingFindings = this.store.listFindings(task.id);
		const runDir = join(this.workspaceDir, `task-${task.id}`);
		const worker = this.createGuardedAgent({
			taskId: task.id,
			intentId,
			role: workerId,
			systemPrompt: buildWorkerPrompt(task, intentId, summary, {
				hypothesis: typeof intentPayload.hypothesis === "string" ? intentPayload.hypothesis : undefined,
				successCriteria: typeof intentPayload.success_criteria === "string" ? intentPayload.success_criteria : undefined,
				existingFindings,
				siblingIntents,
				runDir,
				honeypotBlock: buildHoneypotPromptBlock(this.store, task.id),
			}),
			tools: toolSet.workerTools(),
			model: endpoint.model,
			apiKey: endpoint.apiKey,
		});
		this.activeWorkers.set(intentId, worker);

		try {
			const ctrlCheck = this.taskControls.get(task.id);
			await promptWithRetry(
				worker,
				`Execute intent #${intentId}: ${summary}`,
				() => Boolean(ctrlCheck?.stopped),
				(attempt, delayMs, errMsg) =>
					this.emit("info", task.id, `Worker ${workerId} transient LLM error (retry ${attempt}/3 in ${delayMs}ms): ${errMsg}`, { intentId }),
			);
			if (worker.state.errorMessage && !ctrlCheck?.stopped) {
				throw new Error(`LLM error (${endpoint.model.provider}/${endpoint.model.id}): ${worker.state.errorMessage}`);
			}
			const messages = worker.state.messages;
			const lastAssistant = [...messages].reverse().find((m) => m.role === "assistant");
			const finalText =
				lastAssistant && "content" in lastAssistant && Array.isArray(lastAssistant.content)
					? lastAssistant.content
							.filter((c): c is { type: "text"; text: string } => c.type === "text")
							.map((c) => c.text)
							.join("\n")
					: "";

			const refused = detectRefusal(finalText);
			const node = this.store.getExplorationNode(intentId);
			const ctrl = this.taskControls.get(task.id);
			const wasStopped = Boolean(ctrl?.stopped) || node?.state === "stopped";
			if (!wasStopped && !refused && node?.assetIds?.length) {
				this.store.markAssetsTested(node.assetIds, intentId);
			}
			this.store.updateExplorationNode(intentId, {
				state: wasStopped ? "stopped" : refused ? "blocked" : "exhausted",
				blockedReason: wasStopped ? (node?.blockedReason || "stopped_by_operator") : refused ? "model_refusal" : "",
				payload: {
					...(node?.payload ?? {}),
					finalOutput: finalText.slice(0, 16_000),
					wallMs: Date.now() - startMs,
				},
			});
			this.pool.markSuccess(endpoint.id);
			this.emit("worker_finished", task.id, `Worker ${workerId} finished intent #${intentId}`, { intentId });
		} catch (err) {
			const msg = err instanceof Error ? err.message : String(err);
			const ctrl = this.taskControls.get(task.id);
			const node = this.store.getExplorationNode(intentId);
			if (ctrl?.stopped || node?.state === "stopped") {
				this.store.updateExplorationNode(intentId, { state: "stopped", blockedReason: node?.blockedReason || "stopped_by_operator" });
			} else {
				this.pool.markFailure(endpoint.id, msg);
				this.store.updateExplorationNode(intentId, { state: "blocked", blockedReason: msg });
				this.emit("error", task.id, `Worker ${workerId} failed: ${msg}`, { intentId });
			}
		} finally {
			this.recordAgentUsage(task.id, intentId, workerId, endpoint.model, worker);
			this.activeWorkers.delete(intentId);
			this.taskControls.get(task.id)?.agents.delete(workerId);
		}
	}

	async retestFinding(taskId: number, findingId: number): Promise<FindingRetest> {
		const task = this.store.getTask(taskId);
		const finding = this.store.getFinding(findingId);
		if (!task || !finding) throw new Error(`Task #${taskId} or Finding #${findingId} not found`);

		const endpoint = this.pool.select();
		if (!endpoint) throw new Error("No LLM endpoint available for retester");

		const toolSet = this.createToolSet(taskId, null, `retester-${findingId}`);
		const agent = this.createGuardedAgent({
			taskId,
			role: `retester-${findingId}`,
			systemPrompt: buildRetesterPrompt(task, finding.id, finding.title, finding.reproduction),
			tools: toolSet.retesterTools(),
			model: endpoint.model,
			apiKey: endpoint.apiKey,
		});
		try {
			await agent.prompt(`Verify finding #${finding.id} (${finding.title}) and report whether it is still_vulnerable, fixed, or inconclusive.`);
			if (agent.state.errorMessage) {
				throw new Error(`LLM error (${endpoint.model.provider}/${endpoint.model.id}): ${agent.state.errorMessage}`);
			}
			this.pool.markSuccess(endpoint.id);
		} catch (err) {
			this.pool.markFailure(endpoint.id, err instanceof Error ? err.message : String(err));
			throw err;
		} finally {
			this.recordAgentUsage(taskId, null, `retester-${findingId}`, endpoint.model, agent);
		}
		const lastAssistant = [...agent.state.messages].reverse().find((m) => m.role === "assistant");
		const notes =
			lastAssistant && "content" in lastAssistant && Array.isArray(lastAssistant.content)
				? lastAssistant.content
						.filter((c): c is { type: "text"; text: string } => c.type === "text")
						.map((c) => c.text)
						.join("\n")
				: "";

		const toolEvidence = agent.state.messages
			.filter((m) => m.role === "toolResult" && "content" in m && Array.isArray(m.content))
			.slice(-3)
			.map((m) =>
				(m.content as Array<{ type: string; text?: string }>)
					.filter((c) => c.type === "text" && c.text)
					.map((c) => c.text!)
					.join("\n"),
			)
			.join("\n---\n")
			.slice(0, 4000);

		const lower = notes.toLowerCase();
		const status: FindingRetest["status"] =
			lower.includes("still_vulnerable") ||
			lower.includes("not fixed") ||
			lower.includes("still vulnerable") ||
			lower.includes("reproduced")
				? "still_vulnerable"
				: /\bfixed\b|\bremediated\b|\bpatched\b/.test(lower)
					? "fixed"
					: "inconclusive";

		if (status === "fixed") this.store.updateFindingStatus(finding.id, "fixed");
		else if (status === "still_vulnerable") this.store.updateFindingStatus(finding.id, "verified");

		return this.store.addFindingRetest({
			findingId: finding.id,
			taskId,
			status,
			notes: notes.slice(0, 8000),
			evidence: maskSecrets(toolEvidence),
		});
	}

	async askSideQuestion(taskId: number, question: string): Promise<SideQuestion> {
		const sq = this.store.addSideQuestion(taskId, question);
		const endpoint = this.pool.select();
		if (!endpoint) return sq;
		const overview = this.store.getGraphOverview(taskId);
		const agent = new Agent({
			streamFn: this.streamFn,
			getApiKey: endpoint.apiKey ? () => endpoint.apiKey : undefined,
			initialState: {
				systemPrompt: "You are a concise pentest analyst answering an operator's side-question based strictly on the task's dual graph state.",
				model: endpoint.model,
				tools: [],
			},
		});
		try {
			await agent.prompt(`Graph Overview:\n${JSON.stringify(overview, null, 2)}\n\nOperator Question: ${question}`);
			if (agent.state.errorMessage) {
				throw new Error(`LLM error (${endpoint.model.provider}/${endpoint.model.id}): ${agent.state.errorMessage}`);
			}
			this.pool.markSuccess(endpoint.id);
		} catch (err) {
			this.pool.markFailure(endpoint.id, err instanceof Error ? err.message : String(err));
			throw err;
		} finally {
			this.recordAgentUsage(taskId, null, "sidequestion", endpoint.model, agent);
		}
		const lastAssistant = [...agent.state.messages].reverse().find((m) => m.role === "assistant");
		const answer =
			lastAssistant && "content" in lastAssistant && Array.isArray(lastAssistant.content)
				? lastAssistant.content
						.filter((c): c is { type: "text"; text: string } => c.type === "text")
						.map((c) => c.text)
						.join("\n")
				: "";
		return this.store.answerSideQuestion(sq.id, answer) ?? sq;
	}
}
