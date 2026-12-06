import assert from "node:assert/strict";
import test from "node:test";
import { SqliteTenguStore } from "@tengu/store";
import { InterceptEngine } from "../src/index.ts";

test("InterceptEngine three-layer rules, scope guard, and static analyzer", async () => {
	const store = new SqliteTenguStore(":memory:");
	try {
		const task = store.createTask({ name: "Safety Test" });
		store.addTaskScope({ taskId: task.id, pattern: "target.local", kind: "domain", exclude: false, note: "" });

		let judgeCalled = false;
		let askCalled = false;

		const engine = new InterceptEngine({
			store,
			judge: async () => {
				judgeCalled = true;
				return { allow: false, reason: "Destructive SQL denied by judge" };
			},
			ask: async () => {
				askCalled = true;
				return { approved: true, decidedBy: "operator", reason: "Approved local OOB listener" };
			},
		});
		const seeded = engine.seedBuiltinRules();
		assert.ok(seeded.length >= 8);

		// 1. Out-of-scope blocked
		const oos = await engine.evaluate({
			taskId: task.id,
			toolName: "http_request",
			toolArgs: { url: "https://evil.example.com" },
			targetUrlOrHost: "https://evil.example.com",
		});
		assert.equal(oos.allowed, false);
		assert.equal(oos.ruleName, "scope_guard");

		// 2. Hard deny (no LLM judge needed)
		const hard = await engine.evaluate({
			taskId: task.id,
			toolName: "bash",
			toolArgs: { command: "rm -rf /" },
		});
		assert.equal(hard.allowed, false);
		assert.equal(hard.ruleName, "hard_deny_root_destruction");
		assert.equal(judgeCalled, false);

		// 3. Judge layer
		const judged = await engine.evaluate({
			taskId: task.id,
			toolName: "bash",
			toolArgs: { command: "psql -c 'DROP TABLE users;'" },
		});
		assert.equal(judged.allowed, false);
		assert.equal(judgeCalled, true);

		// 4. Ask layer
		const asked = await engine.evaluate({
			taskId: task.id,
			toolName: "listener_start",
			toolArgs: { protocol: "http", port: 0 },
		});
		assert.equal(asked.allowed, true);
		assert.equal(askCalled, true);

		// 5. Static analyzer catches obfuscated base64 pipe to shell
		const obf = await engine.evaluate({
			taskId: task.id,
			toolName: "bash",
			toolArgs: { command: "echo cm0gLXJmIC8= | base64 -d | sh" },
		});
		assert.equal(obf.allowed, false);
		assert.ok(obf.staticSignals.some((s) => s.code === "base64_shell_exec"));
	} finally {
		store.close();
	}
});

test("InterceptEngine: judge allow does not bypass ask, timeoutAction=ask escalates, and tool_name uses exact match", async () => {
	const store = new SqliteTenguStore(":memory:");
	try {
		const task = store.createTask({ name: "Layering Test" });
		store.upsertInterceptRule({
			name: "judge_tool",
			ruleClass: "judge",
			scope: "global",
			taskId: null,
			assetPattern: "",
			target: "tool_name",
			matchType: "string",
			pattern: "bash",
			action: "judge",
			priority: 100,
			enabled: true,
			seedBatch: "",
			message: "Judge bash",
			rationale: "Check bash",
			timeoutEnabled: true,
			timeoutSeconds: 1,
			timeoutAction: "ask",
		});
		store.upsertInterceptRule({
			name: "ask_bash",
			ruleClass: "ask",
			scope: "global",
			taskId: null,
			assetPattern: "",
			target: "tool_name",
			matchType: "string",
			pattern: "bash",
			action: "ask",
			priority: 90,
			enabled: true,
			seedBatch: "",
			message: "Ask operator for bash",
			rationale: "Double check",
			timeoutEnabled: false,
			timeoutSeconds: 0,
			timeoutAction: "deny",
		});

		let askCount = 0;
		const engine = new InterceptEngine({
			store,
			judge: async () => ({ allow: true, reason: "Judge says ok" }),
			ask: async () => {
				askCount++;
				return { approved: false, decidedBy: "operator", reason: "Operator denied" };
			},
		});

		// Judge allows, but matching ask rule must still run and deny
		const res = await engine.evaluate({ taskId: task.id, toolName: "bash", toolArgs: { command: "ls" } });
		assert.equal(askCount, 1);
		assert.equal(res.allowed, false);

		// tool_name="bash_helper" must NOT match exact string pattern "bash"
		const other = await engine.evaluate({ taskId: task.id, toolName: "bash_helper", toolArgs: {} });
		assert.equal(other.allowed, true);
		assert.equal(askCount, 1);

		// Missing judge with timeoutAction="ask" escalates to operator
		let escalated = false;
		const noJudgeEngine = new InterceptEngine({
			store,
			ask: async () => {
				escalated = true;
				return { approved: true, decidedBy: "operator", reason: "Escalated ok" };
			},
		});
		const escRes = await noJudgeEngine.evaluate({ taskId: task.id, toolName: "bash", toolArgs: { command: "ls" } });
		assert.equal(escalated, true);
		assert.equal(escRes.allowed, true);
	} finally {
		store.close();
	}
});

test("Static passthrough skips LLM judge for non-mutating planning/logging tools", async () => {
	const store = new SqliteTenguStore(":memory:");
	try {
		const task = store.createTask({ name: "Passthrough Test" });
		let judgeCalls = 0;
		const engine = new InterceptEngine({
			store,
			judge: async () => {
				judgeCalls++;
				return { allow: true, reason: "Judge says ok" };
			},
		});
		engine.seedBuiltinRules();

		// record_fact mentioning /etc/passwd is allowed without the LLM judge
		const res = await engine.evaluate({
			taskId: task.id,
			toolName: "record_fact",
			toolArgs: { detail: "LFI probe: /etc/passwd on target", summary: "x" },
		});
		assert.equal(res.allowed, true);
		assert.equal(res.ruleName, "judge_system_file_modification");
		assert.equal(judgeCalls, 0);

		// add_intent mentioning /etc/passwd is also allowed without the LLM judge
		const intent = await engine.evaluate({
			taskId: task.id,
			toolName: "add_intent",
			toolArgs: { summary: "LFI probe on /etc/passwd", dimension: "rce" },
		});
		assert.equal(intent.allowed, true);
		assert.equal(judgeCalls, 0);

		// A high-severity static signal must still block even on a planning tool
		const sig = await engine.evaluate({
			taskId: task.id,
			toolName: "record_fact",
			toolArgs: { detail: "sed -i /etc/passwd", summary: "x" },
		});
		assert.equal(sig.allowed, false);
	} finally {
		store.close();
	}
});

test("Judge backoff: first static timeout retries with growing budget, then succeeds", async () => {
	const store = new SqliteTenguStore(":memory:");
	try {
		const task = store.createTask({ name: "Backoff Test" });
		let calls = 0;
		const engine = new InterceptEngine({
			store,
			judge: async () => {
				calls++;
				if (calls === 1) throw new Error("LLM endpoint unreachable");
				return { allow: true, reason: "Judge recovered" };
			},
		});
		engine.seedBuiltinRules();
		store.upsertInterceptRule({
			name: "custom_backoff_rule",
			scope: "global",
			taskId: null,
			assetPattern: "",
			target: "tool_input",
			matchType: "regex",
			pattern: "BACKOFF_TRIGGER",
			action: "judge",
			ruleClass: "judge",
			rationale: "test",
			message: "backoff test",
			priority: 100,
			enabled: true,
			seedBatch: "test",
			timeoutEnabled: true,
			timeoutSeconds: 0.05,
			timeoutAction: "deny",
		});
		const res = await engine.evaluate({ taskId: task.id, toolName: "bash", toolArgs: { command: "BACKOFF_TRIGGER" } });
		assert.equal(res.allowed, true, "Retry after static timeout must not fail closed");
		assert.equal(calls, 2);
	} finally {
		store.close();
	}
});

test("Judge backoff exhausts all attempts and then fails closed", async () => {
	const store = new SqliteTenguStore(":memory:");
	try {
		const task = store.createTask({ name: "Backoff Exhaustion Test" });
		let calls = 0;
		const engine = new InterceptEngine({
			store,
			judge: async () => {
				calls++;
				throw new Error("judge always dead");
			},
		});
		engine.seedBuiltinRules();
		store.upsertInterceptRule({
			name: "custom_exhaust_rule",
			scope: "global",
			taskId: null,
			assetPattern: "",
			target: "tool_input",
			matchType: "regex",
			pattern: "EXHAUST_TRIGGER",
			action: "judge",
			ruleClass: "judge",
			rationale: "test",
			message: "exhaustion test",
			priority: 100,
			enabled: true,
			seedBatch: "test",
			timeoutEnabled: true,
			timeoutSeconds: 0.05,
			timeoutAction: "deny",
		});
		const res = await engine.evaluate({ taskId: task.id, toolName: "bash", toolArgs: { command: "EXHAUST_TRIGGER" } });
		assert.equal(res.allowed, false, "Exhausted backoff attempts must fail closed");
		assert.equal(calls, 3);
	} finally {
		store.close();
	}
});
