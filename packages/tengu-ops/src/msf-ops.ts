import { execFile } from "node:child_process";
import { accessSync, constants } from "node:fs";
import { delimiter, join } from "node:path";

export interface MsfvenomOptions {
	payload: string;
	format?: string;
	arch?: string;
	platform?: string;
	encode?: string;
	lhost?: string;
	lport?: number;
	iterations?: number;
	timeoutSec?: number;
}

export interface MsfvenomResult {
	ok: boolean;
	binary: string | null;
	payload: string;
	stderr: string;
	exitCode: number | null;
	durationMs: number;
}

function resolveMsfvenomBinary(): string | null {
	const dirs = (process.env.PATH ?? "").split(delimiter).filter(Boolean);
	for (const d of dirs) {
		const candidate = join(d, "msfvenom");
		try {
			accessSync(candidate, constants.X_OK);
			return candidate;
		} catch {
			// not here
		}
	}
	return null;
}

export async function runMsfvenom(opts: MsfvenomOptions): Promise<MsfvenomResult> {
	const start = Date.now();
	const binary = resolveMsfvenomBinary();
	if (!binary) {
		return {
			ok: false,
			binary: null,
			payload: "",
			stderr: "msfvenom not found on PATH (install metasploit-framework)",
			exitCode: null,
			durationMs: Date.now() - start,
		};
	}
	const payload = opts.payload.trim();
	if (!payload) {
		return {
			ok: false,
			binary,
			payload: "",
			stderr: "payload is required (e.g. linux/x64/shell_reverse_tcp)",
			exitCode: null,
			durationMs: Date.now() - start,
		};
	}
	if (payload.startsWith("-")) {
		return {
			ok: false,
			binary,
			payload: "",
			stderr: `Invalid payload "${payload}": must not start with '-'`,
			exitCode: null,
			durationMs: Date.now() - start,
		};
	}

	const args: string[] = ["-p", payload];
	if (opts.format?.trim()) args.push("-f", opts.format.trim());
	if (opts.arch?.trim()) args.push("-a", opts.arch.trim());
	if (opts.platform?.trim()) args.push("--platform", opts.platform.trim());
	if (opts.encode?.trim()) args.push("-e", opts.encode.trim());
	if (opts.iterations != null && opts.iterations > 1) args.push("-i", String(Math.floor(opts.iterations)));
	if (opts.lhost?.trim()) args.push(`LHOST=${opts.lhost.trim()}`);
	if (opts.lport != null && Number.isInteger(opts.lport) && opts.lport > 0 && opts.lport < 65536) {
		args.push(`LPORT=${opts.lport}`);
	}

	const timeoutMs = Math.max(5, Math.min(120, opts.timeoutSec ?? 30)) * 1000;
	return new Promise((resolve) => {
		execFile(
			binary,
			args,
			{ timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024, env: process.env },
			(err, stdout, stderr) => {
				const code = err && typeof (err as { code?: unknown }).code === "number" ? Number((err as { code: number }).code) : err ? 1 : 0;
				resolve({
					ok: !err,
					binary,
					payload: String(stdout ?? ""),
					stderr: String(stderr ?? ""),
					exitCode: code,
					durationMs: Date.now() - start,
				});
			},
		);
	});
}
