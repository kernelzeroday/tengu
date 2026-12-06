import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import test from "node:test";
import { createTempDir } from "../../../test/helpers/mock-servers.ts";

const CLI_BIN = resolve(import.meta.dirname, "../dist/cli.js");
const PTY_DRIVER = resolve(import.meta.dirname, "../../../test/helpers/pty-driver.py");

test("Smoke: real PTY TUI renders alt-screen, handles /help, Esc, Tab, Kitty Shift+Enter, SGR mouse, SIGWINCH, and Ctrl+C x2 exit", () => {
	const tmp = createTempDir("tengu-smoke-pty-");
	try {
		const spec = {
			argv: [process.execPath, CLI_BIN],
			env: {
				HOME: tmp.dir,
				TENGU_HOME: join(tmp.dir, ".tengu"),
				TERM: "xterm-256color",
			},
			cols: 120,
			rows: 35,
			timeout: 15,
			steps: [
				{ op: "wait_for", text: "TENGU", timeout: 6 },
				{ op: "send", data: "/help\r", afterMs: 200 },
				{ op: "send", data: "\x1b", afterMs: 150 },
				{ op: "send", data: "\t", afterMs: 150 },
				// Kitty CSI-u Shift+Enter + text into multiline composer
				{ op: "send", data: "hi\x1b[13;2uworld", afterMs: 150 },
				// SGR mouse wheel up
				{ op: "send", data: "\x1b[<64;20;10M", afterMs: 150 },
				// Real SIGWINCH resizes
				{ op: "resize", cols: 70, rows: 20, afterMs: 150 },
				{ op: "resize", cols: 140, rows: 40, afterMs: 150 },
				// Ctrl+C clears composer -> Ctrl+C arms exit -> Ctrl+C exits cleanly
				{ op: "send", data: "\x03", afterMs: 120 },
				{ op: "send", data: "\x03", afterMs: 120 },
				{ op: "send", data: "\x03", afterMs: 250 },
			],
		};

		const raw = execFileSync("python3", [PTY_DRIVER], {
			input: JSON.stringify(spec),
			encoding: "utf8",
			timeout: 20_000,
		});
		const result = JSON.parse(raw) as {
			exitCode: number | null;
			output: string;
			timedOut: boolean;
			stepErrors: string[];
		};

		assert.deepEqual(result.stepErrors, [], `PTY step errors: ${result.stepErrors.join("; ")}`);
		assert.equal(result.timedOut, false, "Real PTY TUI should exit cleanly after Ctrl+C double-press");
		assert.equal(result.exitCode, 0, `Expected exit code 0, got ${result.exitCode}`);
		assert.ok(result.output.includes("\x1b[?1049h"), "Expected alt-screen entry sequence");
		assert.ok(result.output.includes("\x1b[?1049l"), "Expected alt-screen restore sequence on exit");
		assert.ok(result.output.includes("TENGU"), "Expected TENGU cockpit header in PTY output");
	} finally {
		tmp.cleanup();
	}
});

test("Smoke: logs TUI wraps long lines across multi rows instead of truncating", () => {
	const tmp = createTempDir("tengu-smoke-logs-wrap-");
	try {
		const logDir = join(tmp.dir, ".tengu");
		mkdirSync(logDir, { recursive: true });
		const longLine = "2026-12-06T18:00:00Z [tool_call] alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigma tau wrapped-tail-marker one two three four five six seven eight";
		writeFileSync(join(logDir, "tengu.log"), `${longLine}\n`);
		const spec = {
			argv: [process.execPath, CLI_BIN, "logs"],
			env: {
				HOME: tmp.dir,
				TENGU_HOME: logDir,
				TERM: "xterm-256color",
			},
			cols: 100,
			rows: 30,
			timeout: 6,
			steps: [
				{ op: "wait_for", text: "TENGU LOGS", timeout: 5 },
				{ op: "send", data: "q", afterMs: 400 },
			],
		};
		const raw = execFileSync("python3", [PTY_DRIVER], {
			input: JSON.stringify(spec),
			encoding: "utf8",
			timeout: 15_000,
		});
		const result = JSON.parse(raw) as { output: string; stepErrors: string[] };
		// Strip ANSI escapes before matching
		const plain = result.output.replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, "");
		assert.deepEqual(result.stepErrors, [], `PTY step errors: ${result.stepErrors.join("; ")}`);
		assert.ok(plain.includes("wrapped-tail-marker"), "wrapped line tail should appear on a continuation row");
		// The [tool_call] raw line is classified magenta; the wrapped tail row must carry it (continuation row, not just first)
		assert.ok(result.output.includes("\x1b[35m"), "wrapped rows of a [tool_call] line should carry ANSI magenta");
		const tailWrapped = result.output.match(/\x1b\[35m[^\x1b]*wrapped-tail-marker/);
		assert.ok(tailWrapped, "wrapped continuation row with the tail marker should be wrapped in ANSI magenta");
		// Only the body must not truncate; sidebar/header/footer may ellipsis by design.
		// Split into sidebar + body by the separator and assert only on the body region.
		const tailSegments = plain.split(/\r?\n/).filter((l) => l.includes("wrapped-tail-marker"));
		assert.ok(tailSegments.length > 0, "tail marker row present");
		for (const seg of tailSegments) {
			const body = seg.split("│").pop() ?? seg; // sidebar separator is the right edge of the sidebar
			assert.ok(body.includes("wrapped-tail-marker"), "tail marker present in body region");
			assert.ok(!body.includes("…"), `wrapped body row must not carry an ellipsis: ${body}`);
		}
	} finally {
		tmp.cleanup();
	}
});

test("Smoke: logs TUI exits cleanly on q (stdin must not keep the process alive)", () => {
	const tmp = createTempDir("tengu-smoke-logs-pty-");
	try {
		const logDir = join(tmp.dir, ".tengu");
		mkdirSync(logDir, { recursive: true });
		writeFileSync(join(logDir, "tengu.log"), "2026-12-06T18:00:00Z [task_started] test run\n2026-12-06T18:00:01Z [worker_started] worker #1\n");
		const spec = {
			argv: [process.execPath, CLI_BIN, "logs"],
			env: {
				HOME: tmp.dir,
				TENGU_HOME: logDir,
				TERM: "xterm-256color",
			},
			cols: 100,
			rows: 30,
			timeout: 12,
			steps: [
				{ op: "wait_for", text: "TENGU LOGS", timeout: 5 },
				{ op: "send", data: "q", afterMs: 900 },
			],
		};

		const raw = execFileSync("python3", [PTY_DRIVER], {
			input: JSON.stringify(spec),
			encoding: "utf8",
			timeout: 20_000,
		});
		const result = JSON.parse(raw) as {
			exitCode: number | null;
			output: string;
			timedOut: boolean;
			stepErrors: string[];
		};

		assert.deepEqual(result.stepErrors, [], `PTY step errors: ${result.stepErrors.join("; ")}`);
		assert.equal(result.timedOut, false, "logs TUI should exit cleanly on q (not linger on stdin)");
		assert.equal(result.exitCode, 0, `Expected exit code 0, got ${result.exitCode}`);
		assert.ok(result.output.includes("\x1b[?1049h"), "Expected alt-screen entry sequence");
		assert.ok(result.output.includes("\x1b[?1049l"), "Expected alt-screen restore sequence on exit");
		assert.ok(result.output.includes("TENGU LOGS"), "Expected TENGU LOGS header in PTY output");
	} finally {
		tmp.cleanup();
	}
});
