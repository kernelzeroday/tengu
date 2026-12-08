import { execFile } from "node:child_process";
import { accessSync, constants } from "node:fs";
import { delimiter, join } from "node:path";

export type ReaAction = "inspect-artifact" | "inspect-byte-entropy" | "analyze";

export interface ReaOptions {
	action?: ReaAction;
	target: string;
	timeoutSec?: number;
	maxOutputBytes?: number;
}

export interface ReaResult {
	ok: boolean;
	binary: string | null;
	action: ReaAction;
	target: string;
	parsed: Record<string, unknown> | null;
	rawOutput: string;
	stderr: string;
	exitCode: number | null;
	durationMs: number;
	warnings: string[];
}

function resolveReaBinary(): string | null {
	const dirs = (process.env.PATH ?? "").split(delimiter).filter(Boolean);
	const extras = [
		"/home/linuxbrew/.linuxbrew/bin",
		"/opt/homebrew/bin",
		"/usr/local/bin",
		"/usr/bin",
		"/home/kelsey/.local/bin",
		"/home/kelsey/.local/share/mise/installs/rea/latest/node_modules/.bin",
	];
	for (const d of extras) {
		if (!dirs.includes(d)) dirs.push(d);
	}
	for (const d of dirs) {
		const candidate = join(d, "rea");
		try {
			accessSync(candidate, constants.X_OK);
			return candidate;
		} catch {
			// not here
		}
	}
	return null;
}

const VALID_ACTIONS: ReaAction[] = ["inspect-artifact", "inspect-byte-entropy", "analyze"];

export async function runRea(opts: ReaOptions): Promise<ReaResult> {
	const start = Date.now();
	const action: ReaAction = VALID_ACTIONS.includes(opts.action as ReaAction) ? (opts.action as ReaAction) : "inspect-artifact";
	const target = (opts.target ?? "").trim();
	const binary = resolveReaBinary();
	if (!binary) {
		return {
			ok: false,
			binary: null,
			action,
			target,
			parsed: null,
			rawOutput: "",
			stderr: "rea not found on PATH (install rea, e.g. `brew install rea`)",
			exitCode: null,
			durationMs: Date.now() - start,
			warnings: [],
		};
	}
	if (!target) {
		return {
			ok: false,
			binary,
			action,
			target,
			parsed: null,
			rawOutput: "",
			stderr: "target (path to local artifact/binary) is required",
			exitCode: null,
			durationMs: Date.now() - start,
			warnings: [],
		};
	}
	if (target.startsWith("-")) {
		return {
			ok: false,
			binary,
			action,
			target,
			parsed: null,
			rawOutput: "",
			stderr: `Invalid target "${target}": must not start with '-'`,
			exitCode: null,
			durationMs: Date.now() - start,
			warnings: [],
		};
	}

	const args = [action, target, "--format", "json", "--no-retain"];
	const timeoutMs = Math.max(5, Math.min(300, opts.timeoutSec ?? 60)) * 1000;
	const maxOutputBytes = opts.maxOutputBytes ?? 4 * 1024 * 1024;

	return new Promise((resolve) => {
		execFile(
			binary,
			args,
			{ timeout: timeoutMs, maxBuffer: maxOutputBytes, env: process.env },
			(err, stdout, stderr) => {
				const code = err && typeof (err as { code?: unknown }).code === "number" ? Number((err as { code: number }).code) : err ? 1 : 0;
				const out = String(stdout ?? "");
				const errOut = String(stderr ?? "");
				const warnings: string[] = [];
				let parsed: Record<string, unknown> | null = null;
				try {
					const trimmed = out.trim();
					if (trimmed) {
						parsed = JSON.parse(trimmed) as Record<string, unknown>;
					}
				} catch {
					warnings.push("non-JSON output — falling back to raw text");
				}
				if (!parsed && errOut.trim()) {
					warnings.push(errOut.trim());
				}
				// rea exits non-zero with error envelope when analysis fails (e.g. missing providers).
				// Report the failure honestly but keep the parsed body when it parses cleanly.
				const errMsg = errOut.trim() || out.trim() || (err ? String(err) : "");
				const analysisFailed =
					parsed != null &&
					((parsed["error"] != null) || (typeof parsed["code"] === "string" && parsed["code"] === "unsupported_target") || (typeof parsed["code"] === "string" && parsed["code"] === "provider_unavailable"));
				const ok = !err && !analysisFailed;
				resolve({
					ok,
					binary,
					action,
					target,
					parsed,
					rawOutput: out,
					stderr: errOut,
					exitCode: code,
					durationMs: Date.now() - start,
					warnings: ok ? warnings : [...warnings.slice(0, 3), errMsg ? errMsg.slice(0, 2_000) : ""],
				});
			},
		);
	});
}
