import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createAssistantMessageEventStream, type AssistantMessage } from "@earendil-works/pi-ai";
import { TuiAltScreen, visibleWidth, type Terminal } from "@earendil-works/pi-tui";
import { LlmPool, TenguOrchestrator, writeLiveStatusSnapshot } from "@tengu/engine";
import { InterceptEngine } from "@tengu/intercept";
import { SqliteTenguStore } from "@tengu/store";
import {
	ChatStreamState,
	computeBackoffMs,
	getStatusFilePath,
	isTransientLlmError,
	PickerModal,
	renderAgentCard,
	renderMarkdown,
	ScrollableModal,
	shimmerText,
	TenguCockpitApp,
	TenguSessionManager,
	type PiModelConfig,
} from "../src/index.ts";

function makeMockPiConfig(replyText: string): PiModelConfig {
	const model = {
		id: "inkling-2-mini",
		name: "Inkling 2 Mini",
		api: "openai-completions" as const,
		provider: "kelsey-ai-llama.cpp",
		baseUrl: "http://127.0.0.1:8080/v1",
		reasoning: false,
		input: ["text" as const],
		cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
		contextWindow: 262144,
		maxTokens: 8192,
	};
	return {
		agentDir: "/tmp/mock-pi",
		defaultProvider: model.provider,
		defaultModelId: model.id,
		active: { provider: model.provider, model, apiKey: "test-key", isDefault: true },
		available: [{ provider: model.provider, model, apiKey: "test-key", isDefault: true }],
		streamFn: () => {
			const stream = createAssistantMessageEventStream();
			const msg: AssistantMessage = {
				role: "assistant",
				content: [{ type: "text", text: replyText }],
				api: model.api,
				provider: model.provider,
				model: model.id,
				usage: { input: 10, output: 10, cacheRead: 0, cacheWrite: 0, totalTokens: 20, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } },
				stopReason: "stop",
				timestamp: Date.now(),
			};
			queueMicrotask(() => {
				stream.push({ type: "start", partial: msg });
				stream.push({ type: "done", reason: "stop", message: msg });
			});
			return stream;
		},
	};
}

test("Persistent JSONL sessions save, list, and resume full chat transcripts", async () => {
	const dir = mkdtempSync(join(tmpdir(), "tengu-sess-"));
	const store = new SqliteTenguStore(":memory:");
	try {
		const piConfig = makeMockPiConfig("Configured localhost scope and max 2 workers.");
		const app = new TenguCockpitApp({
			store,
			intercept: new InterceptEngine({ store }),
			piConfig,
			tenguHome: dir,
			getRows: () => 28,
		});

		await app.submitPrompt("configure localhost with 2 workers");
		const sessId = app.currentSession.header.id;

		// Verify saved on disk in ~/.tengu/sessions/*.jsonl
		const mgr = new TenguSessionManager(dir);
		const list = mgr.listSessions();
		assert.equal(list.length, 1);
		assert.equal(list[0]!.id, sessId);
		assert.equal(list[0]!.messageCount, 2);

		// Resume in a fresh cockpit instance and verify transcript restored
		const resumed = new TenguCockpitApp({
			store,
			intercept: new InterceptEngine({ store }),
			piConfig,
			tenguHome: dir,
			resumeSessionId: true,
			getRows: () => 28,
		});
		assert.equal(resumed.currentSession.header.id, sessId);
		const transcript = resumed.chatLines.join("\n");
		assert.ok(transcript.includes("configure localhost with 2 workers"));
		assert.ok(transcript.includes("Configured localhost scope and max 2 workers."));
	} finally {
		store.close();
		rmSync(dir, { recursive: true, force: true });
	}
});

test("Sparkle-grade ChatStreamState animates prefill -> thinking -> tool -> live streaming Markdown -> finalize", () => {
	const stripAnsi = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, "");
	const cs = new ChatStreamState();
	cs.start("inkling-2-mini");
	assert.ok(stripAnsi(cs.renderLive(70).join("\n")).includes("Connecting…"));
	cs.tick();
	assert.ok(cs.renderLive(70).join("\n").includes("⠙"));

	cs.onThinkingDelta("Checking port 8080 headers...");
	assert.ok(stripAnsi(cs.renderLive(70).join("\n")).includes("Thinking…"));

	cs.onToolStart("configure_task", { max_workers: 2 });
	assert.ok(cs.renderLive(70).join("\n").includes("⚙ configure_task"));
	cs.onToolEnd("configure_task", false);

	cs.onTextDelta("## Ready\n\nUpdated **max_workers** to `2`.");
	const live = cs.renderLive(70).join("\n");
	assert.ok(live.includes("▍"));
	assert.ok(live.includes("Thought for"));

	const committed = cs.finalize(70).join("\n");
	assert.equal(cs.phase, "idle");
	assert.ok(committed.includes("◆ tengu"));
	assert.ok(!committed.includes("▍"));
});

test("Real Markdown rendering, ScrollableModal scrollbar, and PickerModal selection", () => {
	const md = "# Pentest Report\n\n- **Severity**: `HIGH`\n\n```bash\ncurl http://127.0.0.1:8080/health\n```\n";
	const lines = renderMarkdown(md, 60);
	assert.ok(!lines.join("\n").includes("# Pentest Report"));
	assert.ok(lines.join("\n").includes("\x1b["));

	const longMd = Array.from({ length: 25 }, (_, i) => `### Finding ${i + 1}\n\nDetails for **issue ${i + 1}**.`).join("\n\n");
	const modal = new ScrollableModal("Report", [], undefined, longMd);
	const rendered = modal.render(76, 22);
	assert.ok(rendered.some((l) => l.includes("┃")));
	for (const l of rendered) assert.ok(visibleWidth(l) <= 76);

	const picker = new PickerModal("Sessions", [
		{ id: "a", label: "Session A" },
		{ id: "b", label: "Session B" },
	]);
	picker.move(1);
	assert.equal(picker.selectedItem()?.id, "b");
});

test("End-to-end TuiAltScreen routes prompt typing, Tab sidebar switch, SGR wheel scroll, and live telemetry", async () => {
	const dir = mkdtempSync(join(tmpdir(), "tengu-e2e-"));
	const store = new SqliteTenguStore(":memory:");
	let onInputCb: ((data: string) => void) | null = null;
	const mockTerminal: Terminal = {
		columns: 120,
		rows: 30,
		kittyProtocolActive: true,
		start(onInput) {
			onInputCb = onInput;
		},
		stop() {},
		async drainInput() {},
		write() {},
		moveBy() {},
		hideCursor() {},
		showCursor() {},
		clearLine() {},
		clearFromCursor() {},
		clearScreen() {},
		setTitle() {},
	};

	try {
		const task = store.createTask({ name: "E2E Live Test" });
		writeLiveStatusSnapshot(getStatusFilePath(dir, task.id), {
			taskId: task.id,
			pid: process.pid,
			status: "running",
			model: "kelsey-ai-llama.cpp/inkling-2-mini",
			round: 2,
			maxRounds: 12,
			totalTokensGenerated: 1200,
			tokensPerSec: 42.5,
			startedAt: new Date().toISOString(),
			updatedAt: new Date().toISOString(),
			agents: [
				{
					role: "worker-10",
					intentId: 10,
					phase: "streaming",
					currentTool: "",
					toolStartedAt: null,
					tokensGenerated: 300,
					tokensPerSec: 38.0,
					lastSnippet: "Probing /health",
					updatedAt: new Date().toISOString(),
				},
			],
		});

		const tui = new TuiAltScreen(mockTerminal);
		const app = new TenguCockpitApp({
			store,
			intercept: new InterceptEngine({ store }),
			tenguHome: dir,
			initialTaskId: task.id,
			getRows: () => 30,
		});
		app.onRenderNeeded = () => tui.requestRender();
		tui.addInputListener((data) => (app.handleGlobalKey(data) ? { consume: true } : undefined));
		tui.setLayoutRoot(app);
		tui.setFocus(app.promptInput);
		tui.start();

		await new Promise((r) => setTimeout(r, 35));

		// Chat is fullscreen by default (Mission panel closed)
		assert.equal(app.sidebarState, "closed");
		assert.equal(app.sidebarOpen, false);

		// Live telemetry still renders in header when closed
		const closedFrame = app.render(120).join("\n");
		assert.ok(closedFrame.includes("42.5t/s"));
		assert.ok(!closedFrame.includes("worker-10"), "Sidebar content should not render when closed");

		// Ctrl+B opens Mission sidebar -> live telemetry renders in sidebar too
		onInputCb!("\x02");
		assert.equal(app.sidebarState, "open");
		assert.equal(app.sidebarOpen, true);
		const openFrame = app.render(120).join("\n");
		assert.ok(openFrame.includes("worker-10"));

		// Typing goes straight into promptInput (no vi mode, focused by default!)
		onInputCb!("h");
		onInputCb!("i");
		assert.equal(app.promptInput.getValue(), "hi");

		// Tab cycles Mission Sidebar: live -> graph -> findings
		onInputCb!("\t");
		assert.equal(app.sidebarMode, "graph");
		onInputCb!("\t");
		assert.equal(app.sidebarMode, "findings");

		// Trackpad wheel over sidebar (x=100, y=10) scrolls sidebar
		onInputCb!("\x1b[<65;100;10M");
		assert.ok(app.sidebarScroll >= 0);

		// Shift+Tab cycles open -> minimized -> closed -> open
		onInputCb!("\x1b[Z");
		assert.equal(app.sidebarState, "minimized");
		const minFrame = app.render(120).join("\n");
		assert.ok(minFrame.includes("Mission · Findings"));
		assert.ok(minFrame.includes("Expand"));

		onInputCb!("\x1b[Z");
		assert.equal(app.sidebarState, "closed");

		// Ctrl+B opens from closed, then toggles back to closed
		onInputCb!("\x02");
		assert.equal(app.sidebarState, "open");
		onInputCb!("\x02");
		assert.equal(app.sidebarState, "closed");
		assert.equal(app.sidebarOpen, false);

		tui.stop();
		await new Promise((r) => setTimeout(r, 25));
	} finally {
		store.close();
		rmSync(dir, { recursive: true, force: true });
	}
});

test("Established TUI patterns: Ctrl+C/Ctrl+D double-press exit, Tab /command completion, Ctrl+T thinking, Shift+Up/Down scroll, message queue", () => {
	const dir = mkdtempSync(join(tmpdir(), "tengu-pat-"));
	const store = new SqliteTenguStore(":memory:");
	try {
		let quitCount = 0;
		const app = new TenguCockpitApp({
			store,
			intercept: new InterceptEngine({ store }),
			tenguHome: dir,
			getRows: () => 28,
		});
		app.onQuit = () => quitCount++;

		// 1. Ctrl+C with non-empty input clears input and does NOT quit
		app.promptInput.handleInput("hello");
		app.handleGlobalKey("\x03");
		assert.equal(app.promptInput.getValue(), "");
		assert.equal(quitCount, 0);

		// 2. Ctrl+C twice on empty input quits on the second press
		app.handleGlobalKey("\x03");
		assert.equal(quitCount, 0);
		assert.ok(app.statusMessage.includes("Ctrl+C again"));
		app.handleGlobalKey("\x03");
		assert.equal(quitCount, 1);

		// 3. Ctrl+D twice on empty input quits on the second press
		app.handleGlobalKey("\x04");
		assert.equal(quitCount, 1);
		assert.ok(app.statusMessage.includes("Ctrl+D again"));
		app.handleGlobalKey("\x04");
		assert.equal(quitCount, 2);

		// 4. Tab completes /command and cycles matches
		app.promptInput.handleInput("/re");
		app.handleGlobalKey("\t");
		assert.equal(app.promptInput.getValue(), "/resume");
		app.handleGlobalKey("\t");
		assert.equal(app.promptInput.getValue(), "/report");

		// 5. Ctrl+U clears input
		app.handleGlobalKey("\x15");
		assert.equal(app.promptInput.getValue(), "");

		// 6. Ctrl+T toggles thinking display
		assert.equal(app.chatStream.showFullThinking, false);
		app.handleGlobalKey("\x14");
		assert.equal(app.chatStream.showFullThinking, true);

		// 7. Shift+Up / Shift+Down scrolls conversation
		app.handleGlobalKey("\x1b[1;2A");
		assert.equal(app.chatScrollOffset, 2);
		app.handleGlobalKey("\x1b[1;2B");
		assert.equal(app.chatScrollOffset, 0);

		// 8. Message queuing while busy + Up recalls queued message into empty prompt
		app.chatBusy = true;
		void app.submitPrompt("follow-up question");
		assert.equal(app.queuedMessages.length, 1);
		app.handleGlobalKey("\x1b[A");
		assert.equal(app.queuedMessages.length, 0);
		assert.equal(app.promptInput.getValue(), "follow-up question");
	} finally {
		store.close();
		rmSync(dir, { recursive: true, force: true });
	}
});

import { createPiLlmJudge } from "../src/index.ts";

test("createPiLlmJudge evaluates safety rules via Pi model and parses JSON verdict", async () => {
	const piConfig = makeMockPiConfig(JSON.stringify({ allow: false, reason: "Targets production table" }));
	const judge = createPiLlmJudge(piConfig);
	const verdict = await judge({
		rule: {
			id: 1,
			name: "judge_sql_destructive_statement",
			scope: "global",
			taskId: null,
			assetPattern: "",
			target: "tool_input",
			matchType: "regex",
			pattern: "DROP TABLE",
			action: "judge",
			ruleClass: "judge",
			rationale: "Destructive SQL",
			message: "",
			priority: 80,
			enabled: true,
			seedBatch: "v2",
			timeoutEnabled: true,
			timeoutSeconds: 10,
			timeoutAction: "deny",
			createdAt: "",
			updatedAt: "",
		},
		toolName: "bash",
		serializedArgs: '{"command":"psql -c \'DROP TABLE users;\'"}',
		staticSignals: [],
		signal: new AbortController().signal,
	});
	assert.equal(verdict.allow, false);
	assert.equal(verdict.reason, "Targets production table");
});

test("Session resume restores conversation history to Agent, clears task on unlinked session, keeps per-session drafts, and supports multiline composer", async () => {
	const dir = mkdtempSync(join(tmpdir(), "tengu-res-"));
	const store = new SqliteTenguStore(":memory:");
	try {
		const seenMessageCounts: number[] = [];
		const model = {
			id: "inkling-2-mini",
			name: "Inkling 2 Mini",
			api: "openai-completions" as const,
			provider: "kelsey-ai-llama.cpp",
			baseUrl: "http://127.0.0.1:8080/v1",
			reasoning: false,
			input: ["text" as const],
			cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
			contextWindow: 262144,
			maxTokens: 8192,
		};
		const piConfig: PiModelConfig = {
			agentDir: "/tmp/mock-pi",
			defaultProvider: model.provider,
			defaultModelId: model.id,
			active: { provider: model.provider, model, apiKey: "k", isDefault: true },
			available: [{ provider: model.provider, model, apiKey: "k", isDefault: true }],
			streamFn: (_m, ctx) => {
				seenMessageCounts.push(ctx.messages.length);
				const stream = createAssistantMessageEventStream();
				const msg: AssistantMessage = {
					role: "assistant",
					content: [{ type: "text", text: `Seen ${ctx.messages.length} messages` }],
					api: model.api,
					provider: model.provider,
					model: model.id,
					usage: { input: 10, output: 5, cacheRead: 0, cacheWrite: 0, totalTokens: 15, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } },
					stopReason: "stop",
					timestamp: Date.now(),
				};
				queueMicrotask(() => {
					stream.push({ type: "start", partial: msg });
					stream.push({ type: "done", reason: "stop", message: msg });
				});
				return stream;
			},
		};

		const task = store.createTask({ name: "Linked Task" });
		const app1 = new TenguCockpitApp({
			store,
			intercept: new InterceptEngine({ store }),
			piConfig,
			tenguHome: dir,
			initialTaskId: task.id,
			getRows: () => 28,
		});
		await app1.submitPrompt("remember the secret word falcon");
		const sess1Id = app1.currentSession.header.id;

		// Multiline composer (Ctrl+J) + per-session draft isolation
		app1.promptInput.handleInput("line one");
		app1.handleGlobalKey("\n"); // Ctrl+J
		app1.promptInput.handleInput("line two");
		assert.equal(app1.multilinePrefix, "line one");

		// Start unlinked new session -> clears prior task AND saves sess1 draft
		app1.startNewSession("Unlinked Chat", false);
		assert.equal(app1.activeTaskId, null, "Unlinked session must clear prior activeTaskId");
		assert.equal(app1.promptInput.getValue(), "");

		// Switch back to sess1 -> restores multiline draft AND linked task
		app1.switchToSession(sess1Id);
		assert.equal(app1.activeTaskId, task.id);
		assert.equal(app1.multilinePrefix, "line one");
		assert.equal(app1.promptInput.getValue(), "line two");

		// Resume in a fresh cockpit instance and send follow-up -> model sees restored history!
		const app2 = new TenguCockpitApp({
			store,
			intercept: new InterceptEngine({ store }),
			piConfig,
			tenguHome: dir,
			resumeSessionId: sess1Id,
			getRows: () => 28,
		});
		await app2.submitPrompt("what was the secret word?");
		// First call had 1 user msg (+system); resumed call must include prior user + assistant + new user (>= 3 non-system msgs)
		assert.ok(seenMessageCounts[1]! >= 3, `Expected restored history in resumed Agent, saw ${seenMessageCounts[1]} messages`);

		// Usage breakdown distinguishes unknown cost explicitly
		store.recordLlmUsage({
			taskId: task.id,
			intentId: null,
			role: "worker",
			provider: "kelsey-ai-llama.cpp",
			model: "inkling-2-mini",
			inputTokens: 120,
			outputTokens: 80,
			cacheReadTokens: 0,
			costUsd: 0,
		});
		const bd = store.getTaskUsageBreakdown(task.id);
		assert.equal(bd.totalTokens, 200);
		assert.equal(bd.knownCostUsd, null, "Zero/local cost should be reported as unknown (null)");
		assert.equal(bd.byModel[0]!.model, "inkling-2-mini");
	} finally {
		store.close();
		rmSync(dir, { recursive: true, force: true });
	}
});

test("Narrow terminal resize (60x18, 80x22, 140x40) stays within exact viewport bounds across modes and modals", () => {
	const dir = mkdtempSync(join(tmpdir(), "tengu-resize-"));
	const store = new SqliteTenguStore(":memory:");
	try {
		const task = store.createTask({ name: "Resize QA" });
		const app = new TenguCockpitApp({
			store,
			intercept: new InterceptEngine({ store }),
			tenguHome: dir,
			initialTaskId: task.id,
			getRows: () => 18,
		});

		for (const [cols, rows] of [
			[60, 18],
			[80, 22],
			[140, 40],
		] as const) {
			const sizedApp = new TenguCockpitApp({
				store,
				intercept: new InterceptEngine({ store }),
				tenguHome: dir,
				initialTaskId: task.id,
				getRows: () => rows,
			});
			for (const state of ["closed", "minimized", "open"] as const) {
				sizedApp.sidebarState = state;
				const lines = sizedApp.render(cols);
				assert.equal(lines.length, rows, `Expected ${rows} rows at ${cols}x${rows} (${state})`);
				for (const line of lines) {
					assert.ok(visibleWidth(line) <= cols, `Overflow at ${cols}x${rows} (${state}): ${visibleWidth(line)}`);
				}
			}
			const modal = new ScrollableModal("Narrow Modal", ["Long line ".repeat(20)]);
			for (const l of modal.render(Math.min(cols - 4, 80), rows - 4)) {
				assert.ok(visibleWidth(l) <= cols, `Modal overflow at ${cols}x${rows}`);
			}
		}
		assert.ok(app.render(60).length === 18);
	} finally {
		store.close();
		rmSync(dir, { recursive: true, force: true });
	}
});

test("Sparkle TUI patterns: deterministic RGB shimmer, transient error classification, exponential backoff, and live retry recovery", async () => {
	// 1. Deterministic shimmer moves across frames while preserving visible text
	const stripAnsi = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, "");
	const f1 = shimmerText("Thinking", 4, [0, 0, 0], [255, 255, 255]);
	const f2 = shimmerText("Thinking", 8, [0, 0, 0], [255, 255, 255]);
	assert.equal(stripAnsi(f1), "Thinking");
	assert.notEqual(f1, f2);

	// 2. Transient error classification (matches sparkle-core/src/error.rs)
	for (const transient of ["HTTP 429 Too Many Requests", "HTTP 503 Service Unavailable", "fetch failed: ECONNREFUSED", "request timed out"]) {
		assert.equal(isTransientLlmError(transient), true, transient);
	}
	for (const permanent of ["HTTP 400 Bad Request", "HTTP 401 Unauthorized", "HTTP 403 Forbidden", "HTTP 404 Not Found"]) {
		assert.equal(isTransientLlmError(permanent), false, permanent);
	}

	// 3. Exponential backoff with 0..25% jitter capped at 30s
	assert.equal(computeBackoffMs(1000, 1, 30_000, 0), 1000);
	assert.equal(computeBackoffMs(1000, 2, 30_000, 0), 2000);
	assert.equal(computeBackoffMs(1000, 3, 30_000, 0.25), 5000);
	assert.equal(computeBackoffMs(1000, 10, 30_000, 0), 30_000);

	// 4. Prefill progress + retry countdown rendering + error /retry hint in ChatStreamState
	const cs = new ChatStreamState();
	cs.start("inkling-2-mini");
	cs.onPromptProgress({ processed: 83_000, total: 197_000, cache: 12_000, timeMs: 2_000 });
	const livePrefill = stripAnsi(cs.renderLive(80).join("\n"));
	assert.ok(livePrefill.includes("Prefilling 42% (83k/197k), 12k cached"), livePrefill);
	assert.ok(livePrefill.includes("━"), "Should render prefill progress bar");
	cs.onRetrying({ attempt: 1, max: 3, retryAtMs: Date.now() + 2500, reason: "HTTP 503 overloaded" });
	const liveRetry = stripAnsi(cs.renderLive(80).join("\n"));
	assert.ok(liveRetry.includes("Retrying in"));
	assert.ok(liveRetry.includes("(1/3)"));
	cs.errorMessage = "HTTP 503 overloaded";
	const finalLines = stripAnsi(cs.finalize(80).join("\n"));
	assert.ok(finalLines.includes("/retry to try again"));

	// 5. End-to-end automatic transient retry recovery in TenguCockpitApp
	const dir = mkdtempSync(join(tmpdir(), "tengu-retry-"));
	const store = new SqliteTenguStore(":memory:");
	try {
		let calls = 0;
		const baseCfg = makeMockPiConfig("Recovered after retry!");
		const flakyCfg: PiModelConfig = {
			...baseCfg,
			streamFn: (model, ctx, opts) => {
				calls++;
				if (calls === 1) {
					throw new Error("HTTP 503 Service Unavailable");
				}
				return baseCfg.streamFn(model, ctx, opts);
			},
		};
		const app = new TenguCockpitApp({
			store,
			intercept: new InterceptEngine({ store }),
			piConfig: flakyCfg,
			tenguHome: dir,
			getRows: () => 24,
		});
		app.retryBaseMs = 20;
		app.maxRetries = 2;
		await app.submitPrompt("hello retry");
		assert.equal(calls, 2, "Expected 1 transient failure followed by 1 successful retry");
		assert.equal(app.lastFailedPrompt, null);
		assert.ok(app.chatLines.join("\n").includes("Recovered after retry!"));
	} finally {
		store.close();
		rmSync(dir, { recursive: true, force: true });
	}
});

test("Slash-command overlay parity, /sidebar 3-state commands, and Esc/q overlay close", async () => {
	const dir = mkdtempSync(join(tmpdir(), "tengu-slash-"));
	const store = new SqliteTenguStore(":memory:");
	try {
		const task = store.createTask({ name: "Slash Audit" });
		const app = new TenguCockpitApp({
			store,
			intercept: new InterceptEngine({ store }),
			tenguHome: dir,
			initialTaskId: task.id,
			getRows: () => 28,
		});

		const opened: string[] = [];
		app.onOpenOverlay = (kind, detail) => {
			opened.push(detail ? `${kind}:${detail.title}` : kind);
		};

		const overlayCommands = [
			["/sessions", "sessions"],
			["/model", "models"],
			["/models", "models"],
			["/report", "report"],
			["/rules", "rules"],
			["/skills", "skills"],
			["/tasks", "detail:Tasks & Scope"],
			["/scope", "detail:Tasks & Scope"],
			["/evidence", `detail:Evidence — Task #${task.id}`],
			["/traffic", `detail:Recorded Traffic (Redacted) — Task #${task.id}`],
			["/approvals", "detail:Approval & Intercept Decision History"],
			["/usage", `detail:Usage & Cost — Task #${task.id}`],
			["/help", "help"],
		] as const;

		for (const [cmd, expected] of overlayCommands) {
			opened.length = 0;
			await app.submitPrompt(cmd);
			assert.deepEqual(opened, [expected], `Command ${cmd} should open ${expected}`);
		}

		// /sidebar 3-state commands + /minimize
		assert.equal(app.sidebarState, "closed");
		await app.submitPrompt("/sidebar");
		assert.equal(app.sidebarState, "open");
		await app.submitPrompt("/sidebar");
		assert.equal(app.sidebarState, "minimized");
		await app.submitPrompt("/sidebar");
		assert.equal(app.sidebarState, "closed");
		await app.submitPrompt("/sidebar open");
		assert.equal(app.sidebarState, "open");
		await app.submitPrompt("/minimize");
		assert.equal(app.sidebarState, "minimized");
		await app.submitPrompt("/sidebar close");
		assert.equal(app.sidebarState, "closed");
	} finally {
		store.close();
		rmSync(dir, { recursive: true, force: true });
	}
});

test("Agent-rendered cards: renderAgentCard width safety, render_card tool execution, and JSONL session persistence/rehydration", async () => {
	const stripAnsi = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, "");

	// 1. renderAgentCard across all tones and narrow terminal widths
	for (const tone of ["info", "ok", "warning", "error", "running"] as const) {
		for (const width of [24, 40, 80]) {
			const lines = renderAgentCard(
				{
					title: `Scan Summary (${tone}) with a reasonably long title`,
					tone,
					status: tone.toUpperCase(),
					fields: [
						{ key: "Target", value: "https://juice.local:3000/api/v1/users" },
						{ key: "Findings", value: "2 High · 1 Medium" },
					],
					body: ["SQLi confirmed on /rest/products/search", "JWT none-alg rejected cleanly"],
					summary: "Next: verify admin role escalation",
				},
				width,
			);
			assert.ok(lines.length >= 4 && lines.length <= 28, `Card height should stay compact: ${lines.length}`);
			for (const l of lines) {
				assert.ok(visibleWidth(l) <= width, `Card overflow at width=${width} (${tone}): ${visibleWidth(l)}`);
			}
		}
	}

	// 2. End-to-end tool call via render_card -> TUI chat -> JSONL -> resume rehydration
	const dir = mkdtempSync(join(tmpdir(), "tengu-card-"));
	const store = new SqliteTenguStore(":memory:");
	try {
		const intercept = new InterceptEngine({ store });
		const orchestrator = new TenguOrchestrator({
			store,
			intercept,
			pool: new LlmPool([]),
			workspaceDir: join(dir, "workspace"),
		});
		const model = {
			id: "inkling-2-mini",
			name: "Inkling 2 Mini",
			api: "openai-completions" as const,
			provider: "kelsey-ai-llama.cpp",
			baseUrl: "http://127.0.0.1:8080/v1",
			reasoning: false,
			input: ["text" as const],
			cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
			contextWindow: 262144,
			maxTokens: 8192,
		};
		let turn = 0;
		const piConfig: PiModelConfig = {
			agentDir: "/tmp/mock-pi",
			defaultProvider: model.provider,
			defaultModelId: model.id,
			active: { provider: model.provider, model, apiKey: "test-key", isDefault: true },
			available: [{ provider: model.provider, model, apiKey: "test-key", isDefault: true }],
			streamFn: () => {
				turn++;
				const stream = createAssistantMessageEventStream();
				const msg: AssistantMessage =
					turn === 1
						? {
								role: "assistant",
								content: [
									{
										type: "toolCall",
										id: "call_card_1",
										name: "render_card",
										arguments: {
											title: "Target Profile",
											tone: "ok",
											status: "READY",
											fields: [
												{ key: "Host", value: "127.0.0.1:3000" },
												{ key: "Stack", value: "Express / SQLite" },
											],
											body: ["Scope verified and baseline probe succeeded."],
											summary: "Ready for round 1",
										},
									},
								],
								api: model.api,
								provider: model.provider,
								model: model.id,
								usage: { input: 20, output: 15, cacheRead: 0, cacheWrite: 0, totalTokens: 35, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } },
								stopReason: "toolUse",
								timestamp: Date.now(),
							}
						: {
								role: "assistant",
								content: [{ type: "text", text: "Profile card rendered above." }],
								api: model.api,
								provider: model.provider,
								model: model.id,
								usage: { input: 30, output: 10, cacheRead: 0, cacheWrite: 0, totalTokens: 40, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } },
								stopReason: "stop",
								timestamp: Date.now(),
							};
				queueMicrotask(() => {
					stream.push({ type: "start", partial: msg });
					stream.push({ type: "done", reason: msg.stopReason === "toolUse" ? "toolUse" : "stop", message: msg });
				});
				return stream;
			},
		};

		const app = new TenguCockpitApp({
			store,
			intercept,
			orchestrator,
			piConfig,
			tenguHome: dir,
			getRows: () => 30,
		});

		await app.submitPrompt("show me the target profile card");
		const rendered = stripAnsi(app.chatLines.join("\n"));
		assert.ok(rendered.includes("Target Profile"), "Card title should appear in chat transcript");
		assert.ok(rendered.includes("READY"), "Card status badge should appear in chat transcript");
		assert.ok(rendered.includes("127.0.0.1:3000"), "Card field value should appear in chat transcript");
		assert.ok(rendered.includes("Profile card rendered above."), "Assistant text should appear after card");

		// Verify card persisted into JSONL session file
		const sessId = app.currentSession.header.id;
		const loaded = new TenguSessionManager(dir).loadSession(sessId);
		assert.ok(loaded);
		const assistantEntry = loaded.messages.find((m) => m.message.role === "assistant");
		assert.ok(assistantEntry);
		const cardPart = assistantEntry.message.content.find((c) => c.type === "card");
		assert.ok(cardPart && cardPart.type === "card", "JSONL session must contain serialized card part");
		assert.equal(cardPart.card.title, "Target Profile");
		assert.equal(cardPart.card.tone, "ok");

		// Resume in a fresh cockpit instance and verify card rehydrates cleanly
		const resumed = new TenguCockpitApp({
			store,
			intercept,
			orchestrator,
			piConfig,
			tenguHome: dir,
			resumeSessionId: sessId,
			getRows: () => 30,
		});
		const rehydrated = stripAnsi(resumed.chatLines.join("\n"));
		assert.ok(rehydrated.includes("Target Profile"), "Rehydrated chat must include persisted card title");
		assert.ok(rehydrated.includes("Express / SQLite"), "Rehydrated chat must include persisted card fields");
		assert.ok(rehydrated.includes("Ready for round 1"), "Rehydrated chat must include persisted card summary");
	} finally {
		store.close();
		rmSync(dir, { recursive: true, force: true });
	}
});
