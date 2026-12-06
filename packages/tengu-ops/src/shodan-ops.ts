import { execFile } from "node:child_process";
import { accessSync, constants } from "node:fs";
import { homedir } from "node:os";
import { delimiter, join } from "node:path";

export type ShodanAction = "host" | "domain" | "search" | "count" | "stats" | "info";

export interface ShodanLookupOptions {
	action: ShodanAction;
	target?: string;
	fields?: string;
	limit?: number;
	history?: boolean;
	recordType?: string;
	timeoutSec?: number;
}

export interface ShodanLookupResult {
	ok: boolean;
	action: ShodanAction;
	target?: string;
	binary: string | null;
	exitCode: number | null;
	stdout: string;
	stderr: string;
	discoveredIps: string[];
	discoveredHostnames: string[];
	discoveredPorts: number[];
}

function resolveShodanBinary(): string | null {
	const dirs = (process.env.PATH ?? "").split(delimiter).filter(Boolean);
	const extras = [join(homedir(), ".cargo", "bin"), join(homedir(), ".local", "bin"), "/usr/local/bin", "/usr/bin"];
	for (const d of extras) {
		if (!dirs.includes(d)) dirs.push(d);
	}
	for (const d of dirs) {
		const candidate = join(d, "shodan");
		try {
			accessSync(candidate, constants.X_OK);
			return candidate;
		} catch {
			// not here
		}
	}
	return null;
}

function extractShodanEntities(output: string): { ips: string[]; hostnames: string[]; ports: number[] } {
	const ips = new Set<string>();
	const hostnames = new Set<string>();
	const ports = new Set<number>();

	for (const m of output.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) {
		const ip = m[0];
		const octets = ip.split(".").map(Number);
		if (octets.every((n) => n >= 0 && n <= 255)) ips.add(ip);
	}
	for (const m of output.matchAll(/\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b/gi)) {
		const h = m[1]!.toLowerCase();
		if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) continue;
		if (/\.(png|jpg|jpeg|gif|svg|css|js|json|xml|txt|html|php|asp)$/i.test(h)) continue;
		hostnames.add(h);
	}
	for (const m of output.matchAll(/(?:^|\s|\/)(\d{1,5})\/(?:tcp|udp)\b/gim)) {
		const p = Number(m[1]);
		if (p >= 1 && p <= 65535) ports.add(p);
	}
	return {
		ips: [...ips].slice(0, 200),
		hostnames: [...hostnames].slice(0, 200),
		ports: [...ports].sort((a, b) => a - b),
	};
}

export async function runShodanCli(opts: ShodanLookupOptions): Promise<ShodanLookupResult> {
	const binary = resolveShodanBinary();
	if (!binary) {
		return {
			ok: false,
			action: opts.action,
			target: opts.target,
			binary: null,
			exitCode: null,
			stdout: "",
			stderr: "shodan CLI not found on PATH (checked PATH, ~/.cargo/bin, ~/.local/bin). Install shodan CLI and run `shodan init <API_KEY>`.",
			discoveredIps: [],
			discoveredHostnames: [],
			discoveredPorts: [],
		};
	}

	const args: string[] = [opts.action];
	switch (opts.action) {
		case "host": {
			if (!opts.target?.trim()) {
				return {
					ok: false,
					action: opts.action,
					binary,
					exitCode: null,
					stdout: "",
					stderr: "shodan host requires target (IP address)",
					discoveredIps: [],
					discoveredHostnames: [],
					discoveredPorts: [],
				};
			}
			if (opts.history) args.push("--history");
			args.push(opts.target.trim());
			break;
		}
		case "domain": {
			if (!opts.target?.trim()) {
				return {
					ok: false,
					action: opts.action,
					binary,
					exitCode: null,
					stdout: "",
					stderr: "shodan domain requires target (domain name)",
					discoveredIps: [],
					discoveredHostnames: [],
					discoveredPorts: [],
				};
			}
			if (opts.history) args.push("--history");
			if (opts.recordType?.trim()) args.push("--type", opts.recordType.trim());
			args.push(opts.target.trim());
			break;
		}
		case "search": {
			if (!opts.target?.trim()) {
				return {
					ok: false,
					action: opts.action,
					binary,
					exitCode: null,
					stdout: "",
					stderr: "shodan search requires target (Shodan query string)",
					discoveredIps: [],
					discoveredHostnames: [],
					discoveredPorts: [],
				};
			}
			const fields = opts.fields?.trim() || "ip_str,port,hostnames,org";
			const limit = Math.max(1, Math.min(100, Math.round(opts.limit ?? 25)));
			args.push("--no-color", "--fields", fields, "--limit", String(limit), opts.target.trim());
			break;
		}
		case "count":
		case "stats": {
			if (!opts.target?.trim()) {
				return {
					ok: false,
					action: opts.action,
					binary,
					exitCode: null,
					stdout: "",
					stderr: `shodan ${opts.action} requires target (Shodan query string)`,
					discoveredIps: [],
					discoveredHostnames: [],
					discoveredPorts: [],
				};
			}
			args.push(opts.target.trim());
			break;
		}
		case "info":
			break;
	}

	const timeoutMs = Math.max(5, Math.min(120, opts.timeoutSec ?? 30)) * 1000;
	return await new Promise<ShodanLookupResult>((resolve) => {
		execFile(
			binary,
			args,
			{ timeout: timeoutMs, maxBuffer: 2 * 1024 * 1024, env: process.env },
			(err, stdout, stderr) => {
				const out = String(stdout ?? "");
				const errText = String(stderr ?? (err ? err.message : ""));
				const code = err && typeof (err as { code?: unknown }).code === "number" ? Number((err as { code: number }).code) : err ? 1 : 0;
				const parsed = extractShodanEntities(out);
				resolve({
					ok: !err,
					action: opts.action,
					target: opts.target,
					binary,
					exitCode: code,
					stdout: out.slice(0, 12_000),
					stderr: errText.slice(0, 4_000),
					discoveredIps: parsed.ips,
					discoveredHostnames: parsed.hostnames,
					discoveredPorts: parsed.ports,
				});
			},
		);
	});
}
