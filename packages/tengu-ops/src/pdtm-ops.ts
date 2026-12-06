import { spawn } from "node:child_process";
import { accessSync, constants } from "node:fs";
import { homedir } from "node:os";
import { delimiter, join } from "node:path";
import { checkTargetScope, type AssetNode, type TenguStore } from "@tengu/store";

const MAX_PDTM_OUTPUT_BYTES = 2 * 1024 * 1024;

export interface PdtmRunResult<T> {
	tool: string;
	binary: string | null;
	available: boolean;
	exitCode: number;
	records: T[];
	persistedAssets: number;
	stderr: string;
	durationMs: number;
}

/**
 * Resolves a ProjectDiscovery binary, preferring `~/.pdtm/go/bin/<name>` over `PATH`
 * so official PDTM binaries win over conflicting packages (e.g., Python `httpx`).
 */
export function resolvePdtmBinary(name: string, envPath = process.env.PATH ?? "", pdtmBinDir?: string): string | null {
	const safeName = name.trim();
	if (!safeName || /[/\\]/.test(safeName)) return null;
	const dirs: string[] = [];
	const primaryDir = pdtmBinDir ?? join(homedir(), ".pdtm", "go", "bin");
	dirs.push(primaryDir);
	for (const d of envPath.split(delimiter)) {
		if (d && !dirs.includes(d)) dirs.push(d);
	}
	for (const dir of dirs) {
		const full = join(dir, safeName);
		try {
			accessSync(full, constants.X_OK);
			return full;
		} catch {
			// continue searching
		}
	}
	return null;
}

export function validatePdtmArg(value: string, label: string): string {
	const trimmed = value.trim();
	if (!trimmed) throw new Error(`Empty ${label}`);
	if (trimmed.startsWith("-")) {
		throw new Error(`Invalid ${label} "${trimmed}": must not start with '-'`);
	}
	if (/[\x00-\x1f\x7f]/.test(trimmed)) {
		throw new Error(`Invalid ${label}: contains control characters`);
	}
	return trimmed;
}

function getTaskScopeRules(store: TenguStore, taskId: number) {
	const task = store.getTask(taskId);
	return [
		...store.listTaskScope(taskId),
		...(task?.companyId ? store.listCompanyScope(task.companyId) : []),
	];
}

function isTargetAllowedInTask(store: TenguStore, taskId: number, target: string): boolean {
	const rules = getTaskScopeRules(store, taskId);
	if (rules.length === 0) return true;
	return checkTargetScope(target, rules).inScope;
}

export async function runPdtmJsonl<T = Record<string, unknown>>(input: {
	tool: string;
	args: string[];
	stdinLines?: string[];
	timeoutMs?: number;
	binaryOverride?: string;
}): Promise<{
	binary: string | null;
	available: boolean;
	exitCode: number;
	records: T[];
	stderr: string;
	durationMs: number;
}> {
	const start = Date.now();
	const binary = input.binaryOverride ?? resolvePdtmBinary(input.tool);
	if (!binary) {
		return {
			binary: null,
			available: false,
			exitCode: -1,
			records: [],
			stderr: `${input.tool} binary not found in ~/.pdtm/go/bin or PATH`,
			durationMs: Date.now() - start,
		};
	}

	return new Promise((resolvePromise) => {
		let settled = false;
		let stdout = "";
		let stderr = "";
		const child = spawn(binary, input.args, {
			shell: false,
			stdio: ["pipe", "pipe", "pipe"],
		});

		let killTimer: ReturnType<typeof setTimeout> | null = null;
		const timeoutTimer = setTimeout(() => {
			try {
				child.kill("SIGTERM");
			} catch {
				// ignore
			}
			killTimer = setTimeout(() => {
				try {
					child.kill("SIGKILL");
				} catch {
					// ignore
				}
			}, 3_000);
			killTimer.unref?.();
		}, input.timeoutMs ?? 60_000);

		const finish = (available: boolean, exitCode: number, extraErr?: string) => {
			if (settled) return;
			settled = true;
			clearTimeout(timeoutTimer);
			if (killTimer) clearTimeout(killTimer);
			const records: T[] = [];
			for (const line of stdout.split("\n")) {
				const t = line.trim();
				if (!t || !t.startsWith("{")) continue;
				try {
					records.push(JSON.parse(t) as T);
				} catch {
					// ignore non-JSON progress lines
				}
			}
			const combinedErr = extraErr ? `${stderr}${stderr ? "\n" : ""}${extraErr}` : stderr;
			resolvePromise({
				binary,
				available,
				exitCode,
				records,
				stderr: combinedErr.slice(0, 8192),
				durationMs: Date.now() - start,
			});
		};

		child.stdout?.on("data", (d: Buffer) => {
			if (stdout.length < MAX_PDTM_OUTPUT_BYTES) {
				stdout += d.toString("utf8");
			}
		});
		child.stderr?.on("data", (d: Buffer) => {
			if (stderr.length < 32_768) {
				stderr += d.toString("utf8");
			}
		});
		child.on("error", (err) => {
			finish(false, -1, `${input.tool} failed to start: ${err.message}`);
		});
		child.on("close", (code) => {
			finish(true, code ?? 0);
		});

		if (input.stdinLines && input.stdinLines.length > 0 && child.stdin) {
			child.stdin.on("error", () => {});
			child.stdin.end(`${input.stdinLines.join("\n")}\n`);
		} else {
			child.stdin?.end();
		}
	});
}

// ── 1. subfinder ───────────────────────────────────────────────────────────

export interface SubfinderRecord {
	host: string;
	source?: string;
	input?: string;
}

export async function runSubfinder(input: {
	domain: string;
	all?: boolean;
	timeoutSec?: number;
	store?: TenguStore;
	taskId?: number;
	persistAssets?: boolean;
	binaryOverride?: string;
}): Promise<PdtmRunResult<SubfinderRecord>> {
	const domain = validatePdtmArg(input.domain, "domain");
	const args = ["-d", domain, "-json", "-silent"];
	if (input.all) args.push("-all");
	const raw = await runPdtmJsonl<Record<string, unknown>>({
		tool: "subfinder",
		args,
		timeoutMs: (input.timeoutSec ?? 60) * 1000,
		binaryOverride: input.binaryOverride,
	});
	const records: SubfinderRecord[] = raw.records
		.map((r) => ({
			host: String(r.host ?? "").trim().toLowerCase(),
			source: r.source ? String(r.source) : undefined,
			input: r.input ? String(r.input) : domain,
		}))
		.filter((r) => r.host.length > 0);

	let persistedAssets = 0;
	if (input.store && input.taskId != null && input.persistAssets !== false && records.length > 0) {
		const [parentAsset] = input.store.upsertAssets([
			{ taskId: input.taskId, kind: "domain", value: domain, source: "subfinder" },
		]);
		const allowed = records.filter((r) => isTargetAllowedInTask(input.store!, input.taskId!, r.host));
		const inserted = input.store.upsertAssets(
			allowed.map((r) => ({
				taskId: input.taskId!,
				kind: "subdomain" as const,
				value: r.host,
				label: r.source ? `via ${r.source}` : "subfinder",
				metadata: { source: r.source ?? "subfinder", parentDomain: domain },
				source: "subfinder",
			})),
		);
		if (parentAsset) {
			for (const sub of inserted) {
				if (sub.id !== parentAsset.id) {
					input.store.addAssetEdge(parentAsset.id, sub.id, "has_subdomain");
				}
			}
		}
		persistedAssets = inserted.length;
	}
	return { tool: "subfinder", ...raw, records, persistedAssets };
}

// ── 2. httpx ───────────────────────────────────────────────────────────────

export interface HttpxRecord {
	url: string;
	host?: string;
	port?: string;
	statusCode?: number;
	title?: string;
	webserver?: string;
	tech?: string[];
	cdn?: boolean;
	cdnName?: string;
	ip?: string;
	contentLength?: number;
	contentType?: string;
}

export async function runHttpx(input: {
	targets: string[];
	followRedirects?: boolean;
	techDetect?: boolean;
	timeoutSec?: number;
	store?: TenguStore;
	taskId?: number;
	persistAssets?: boolean;
	binaryOverride?: string;
}): Promise<PdtmRunResult<HttpxRecord>> {
	const targets = input.targets.map((t) => validatePdtmArg(t, "target"));
	if (targets.length === 0) throw new Error("httpx requires at least one target");
	const args = ["-json", "-silent", "-title", "-status-code", "-web-server", "-cdn", "-ip"];
	if (input.techDetect !== false) args.push("-tech-detect");
	if (input.followRedirects) args.push("-follow-redirects");
	const raw = await runPdtmJsonl<Record<string, unknown>>({
		tool: "httpx",
		args,
		stdinLines: targets,
		timeoutMs: (input.timeoutSec ?? 60) * 1000,
		binaryOverride: input.binaryOverride,
	});
	const records: HttpxRecord[] = raw.records
		.map((r) => ({
			url: String(r.url ?? "").trim(),
			host: r.host ? String(r.host) : undefined,
			port: r.port != null ? String(r.port) : undefined,
			statusCode: r.status_code != null ? Number(r.status_code) : undefined,
			title: r.title ? String(r.title) : undefined,
			webserver: r.webserver ? String(r.webserver) : undefined,
			tech: Array.isArray(r.tech) ? r.tech.map(String) : undefined,
			cdn: typeof r.cdn === "boolean" ? r.cdn : undefined,
			cdnName: r.cdn_name ? String(r.cdn_name) : undefined,
			ip: r.host ? String(r.host) : Array.isArray(r.a) && r.a[0] ? String(r.a[0]) : undefined,
			contentLength: r.content_length != null ? Number(r.content_length) : undefined,
			contentType: r.content_type ? String(r.content_type) : undefined,
		}))
		.filter((r) => r.url.length > 0);

	let persistedAssets = 0;
	if (input.store && input.taskId != null && input.persistAssets !== false && records.length > 0) {
		const allowed = records.filter((r) => isTargetAllowedInTask(input.store!, input.taskId!, r.url));
		const inserted = input.store.upsertAssets(
			allowed.map((r) => ({
				taskId: input.taskId!,
				kind: "site" as const,
				value: r.url,
				label: `${r.statusCode ?? ""} ${r.title ?? ""}`.trim() || "httpx",
				metadata: {
					statusCode: r.statusCode,
					title: r.title,
					webserver: r.webserver,
					tech: r.tech,
					cdn: r.cdn,
					cdnName: r.cdnName,
					contentLength: r.contentLength,
					contentType: r.contentType,
				},
				source: "httpx",
			})),
		);
		persistedAssets = inserted.length;
	}
	return { tool: "httpx", ...raw, records, persistedAssets };
}

// ── 3. naabu ───────────────────────────────────────────────────────────────

export interface NaabuRecord {
	host: string;
	ip?: string;
	port: number;
	protocol?: string;
}

export async function runNaabu(input: {
	targets: string[];
	ports?: string;
	topPorts?: string;
	rate?: number;
	timeoutSec?: number;
	store?: TenguStore;
	taskId?: number;
	persistAssets?: boolean;
	binaryOverride?: string;
}): Promise<PdtmRunResult<NaabuRecord>> {
	const targets = input.targets.map((t) => validatePdtmArg(t, "target"));
	if (targets.length === 0) throw new Error("naabu requires at least one target");
	const args = ["-json", "-silent"];
	if (input.ports) args.push("-p", validatePdtmArg(input.ports, "ports"));
	else if (input.topPorts) args.push("-top-ports", validatePdtmArg(input.topPorts, "topPorts"));
	if (input.rate && input.rate > 0) args.push("-rate", String(Math.min(Math.round(input.rate), 10_000)));
	const raw = await runPdtmJsonl<Record<string, unknown>>({
		tool: "naabu",
		args,
		stdinLines: targets,
		timeoutMs: (input.timeoutSec ?? 90) * 1000,
		binaryOverride: input.binaryOverride,
	});
	const records: NaabuRecord[] = raw.records
		.map((r) => ({
			host: String(r.host ?? r.ip ?? "").trim(),
			ip: r.ip ? String(r.ip) : undefined,
			port: Number(r.port ?? 0),
			protocol: r.protocol ? String(r.protocol) : "tcp",
		}))
		.filter((r) => r.host.length > 0 && r.port > 0);

	let persistedAssets = 0;
	if (input.store && input.taskId != null && input.persistAssets !== false && records.length > 0) {
		const allowed = records.filter((r) => isTargetAllowedInTask(input.store!, input.taskId!, r.host));
		const inserted = input.store.upsertAssets(
			allowed.map((r) => ({
				taskId: input.taskId!,
				kind: "port" as const,
				value: `${r.ip || r.host}:${r.port}`,
				label: `${r.protocol ?? "tcp"}/${r.port} on ${r.host}`,
				metadata: { host: r.host, ip: r.ip, port: r.port, protocol: r.protocol ?? "tcp" },
				source: "naabu",
			})),
		);
		persistedAssets = inserted.length;
	}
	return { tool: "naabu", ...raw, records, persistedAssets };
}

// ── 4. katana ──────────────────────────────────────────────────────────────

export interface KatanaRecord {
	endpoint: string;
	method?: string;
	source?: string;
	tag?: string;
	statusCode?: number;
}

export async function runKatana(input: {
	url: string;
	depth?: number;
	jsCrawl?: boolean;
	timeoutSec?: number;
	store?: TenguStore;
	taskId?: number;
	persistAssets?: boolean;
	binaryOverride?: string;
}): Promise<PdtmRunResult<KatanaRecord>> {
	const url = validatePdtmArg(input.url, "url");
	const args = ["-u", url, "-jsonl", "-silent"];
	if (input.depth && input.depth > 0) args.push("-d", String(Math.min(Math.round(input.depth), 6)));
	if (input.jsCrawl !== false) args.push("-jc");
	const raw = await runPdtmJsonl<Record<string, unknown>>({
		tool: "katana",
		args,
		timeoutMs: (input.timeoutSec ?? 90) * 1000,
		binaryOverride: input.binaryOverride,
	});
	const records: KatanaRecord[] = raw.records
		.map((r) => {
			const req = (r.request as Record<string, unknown> | undefined) ?? {};
			const resp = (r.response as Record<string, unknown> | undefined) ?? {};
			return {
				endpoint: String(req.endpoint ?? r.endpoint ?? "").trim(),
				method: req.method ? String(req.method) : "GET",
				source: req.source ? String(req.source) : undefined,
				tag: req.tag ? String(req.tag) : undefined,
				statusCode: resp.status_code != null ? Number(resp.status_code) : undefined,
			};
		})
		.filter((r) => r.endpoint.length > 0);

	let persistedAssets = 0;
	if (input.store && input.taskId != null && input.persistAssets !== false && records.length > 0) {
		const [parentSite] = input.store.upsertAssets([
			{ taskId: input.taskId, kind: "site", value: url, source: "katana" },
		]);
		const allowed = records.filter((r) => isTargetAllowedInTask(input.store!, input.taskId!, r.endpoint));
		const inserted = input.store.upsertAssets(
			allowed.map((r) => ({
				taskId: input.taskId!,
				kind: "endpoint" as const,
				value: r.endpoint,
				label: `${r.method ?? "GET"} ${r.tag ?? ""}`.trim(),
				metadata: { method: r.method, source: r.source, tag: r.tag, statusCode: r.statusCode },
				source: "katana",
			})),
		);
		if (parentSite) {
			for (const ep of inserted) {
				if (ep.id !== parentSite.id) {
					input.store.addAssetEdge(parentSite.id, ep.id, "links_to");
				}
			}
		}
		persistedAssets = inserted.length;
	}
	return { tool: "katana", ...raw, records, persistedAssets };
}

// ── 5. dnsx ────────────────────────────────────────────────────────────────

export interface DnsxRecord {
	host: string;
	a?: string[];
	aaaa?: string[];
	cname?: string[];
	mx?: string[];
	txt?: string[];
	statusCode?: string;
}

export async function runDnsx(input: {
	hosts: string[];
	timeoutSec?: number;
	store?: TenguStore;
	taskId?: number;
	persistAssets?: boolean;
	binaryOverride?: string;
}): Promise<PdtmRunResult<DnsxRecord>> {
	const hosts = input.hosts.map((h) => validatePdtmArg(h, "host"));
	if (hosts.length === 0) throw new Error("dnsx requires at least one host");
	const args = ["-json", "-silent", "-a", "-aaaa", "-cname", "-mx", "-txt", "-resp"];
	const raw = await runPdtmJsonl<Record<string, unknown>>({
		tool: "dnsx",
		args,
		stdinLines: hosts,
		timeoutMs: (input.timeoutSec ?? 45) * 1000,
		binaryOverride: input.binaryOverride,
	});
	const records: DnsxRecord[] = raw.records
		.map((r) => ({
			host: String(r.host ?? "").trim().toLowerCase(),
			a: Array.isArray(r.a) ? r.a.map(String) : undefined,
			aaaa: Array.isArray(r.aaaa) ? r.aaaa.map(String) : undefined,
			cname: Array.isArray(r.cname) ? r.cname.map(String) : undefined,
			mx: Array.isArray(r.mx) ? r.mx.map(String) : undefined,
			txt: Array.isArray(r.txt) ? r.txt.map(String) : undefined,
			statusCode: r.status_code ? String(r.status_code) : undefined,
		}))
		.filter((r) => r.host.length > 0);

	let persistedAssets = 0;
	if (input.store && input.taskId != null && input.persistAssets !== false && records.length > 0) {
		for (const r of records) {
			const ips = [...(r.a ?? []), ...(r.aaaa ?? [])];
			if (ips.length === 0) continue;
			const [hostNode] = input.store.upsertAssets([
				{ taskId: input.taskId, kind: "subdomain", value: r.host, source: "dnsx" },
			]);
			const ipNodes = input.store.upsertAssets(
				ips.map((ip) => ({
					taskId: input.taskId!,
					kind: "ip" as const,
					value: ip,
					label: `resolved from ${r.host}`,
					source: "dnsx",
				})),
			);
			if (hostNode) {
				for (const ipNode of ipNodes) {
					input.store.addAssetEdge(hostNode.id, ipNode.id, "resolves_to");
				}
			}
			persistedAssets += ipNodes.length;
		}
	}
	return { tool: "dnsx", ...raw, records, persistedAssets };
}

// ── 6. tlsx ────────────────────────────────────────────────────────────────

export interface TlsxRecord {
	host: string;
	port?: string;
	cn?: string;
	san?: string[];
	issuer?: string;
	notAfter?: string;
	tlsVersion?: string;
	cipher?: string;
}

export async function runTlsx(input: {
	targets: string[];
	timeoutSec?: number;
	store?: TenguStore;
	taskId?: number;
	persistAssets?: boolean;
	binaryOverride?: string;
}): Promise<PdtmRunResult<TlsxRecord>> {
	const targets = input.targets.map((t) => validatePdtmArg(t, "target"));
	if (targets.length === 0) throw new Error("tlsx requires at least one target");
	const args = ["-json", "-silent", "-san", "-cn", "-issuer", "-not-after", "-tls-version", "-cipher"];
	const raw = await runPdtmJsonl<Record<string, unknown>>({
		tool: "tlsx",
		args,
		stdinLines: targets,
		timeoutMs: (input.timeoutSec ?? 45) * 1000,
		binaryOverride: input.binaryOverride,
	});
	const records: TlsxRecord[] = raw.records
		.map((r) => ({
			host: String(r.host ?? "").trim(),
			port: r.port != null ? String(r.port) : undefined,
			cn: r.subject_cn ? String(r.subject_cn) : undefined,
			san: Array.isArray(r.subject_an) ? r.subject_an.map(String) : undefined,
			issuer: r.issuer_cn ? String(r.issuer_cn) : undefined,
			notAfter: r.not_after ? String(r.not_after) : undefined,
			tlsVersion: r.tls_version ? String(r.tls_version) : undefined,
			cipher: r.cipher ? String(r.cipher) : undefined,
		}))
		.filter((r) => r.host.length > 0);

	let persistedAssets = 0;
	if (input.store && input.taskId != null && input.persistAssets !== false && records.length > 0) {
		for (const r of records) {
			const sans = (r.san ?? [])
				.map((s) => s.replace(/^\*\./, "").trim().toLowerCase())
				.filter((s) => s.length > 0 && isTargetAllowedInTask(input.store!, input.taskId!, s));
			if (sans.length === 0) continue;
			const [hostNode] = input.store.upsertAssets([
				{ taskId: input.taskId, kind: "domain", value: r.host, source: "tlsx" },
			]);
			const sanNodes = input.store.upsertAssets(
				sans.map((san) => ({
					taskId: input.taskId!,
					kind: "subdomain" as const,
					value: san,
					label: `TLS SAN of ${r.host}`,
					metadata: { issuer: r.issuer, tlsVersion: r.tlsVersion, notAfter: r.notAfter },
					source: "tlsx",
				})),
			);
			if (hostNode) {
				for (const s of sanNodes) {
					if (s.id !== hostNode.id) {
						input.store.addAssetEdge(hostNode.id, s.id, "tls_san");
					}
				}
			}
			persistedAssets += sanNodes.length;
		}
	}
	return { tool: "tlsx", ...raw, records, persistedAssets };
}

// ── 7. asnmap ──────────────────────────────────────────────────────────────

export interface AsnmapRecord {
	input: string;
	asn?: string;
	org?: string;
	country?: string;
	cidrs?: string[];
}

export async function runAsnmap(input: {
	targets: string[];
	timeoutSec?: number;
	store?: TenguStore;
	taskId?: number;
	persistAssets?: boolean;
	binaryOverride?: string;
}): Promise<PdtmRunResult<AsnmapRecord>> {
	const targets = input.targets.map((t) => validatePdtmArg(t, "target"));
	if (targets.length === 0) throw new Error("asnmap requires at least one target");
	const raw = await runPdtmJsonl<Record<string, unknown>>({
		tool: "asnmap",
		args: ["-json", "-silent"],
		stdinLines: targets,
		timeoutMs: (input.timeoutSec ?? 45) * 1000,
		binaryOverride: input.binaryOverride,
	});
	const records: AsnmapRecord[] = raw.records.map((r) => ({
		input: String(r.input ?? ""),
		asn: r.as_number ? String(r.as_number) : undefined,
		org: r.as_name ? String(r.as_name) : undefined,
		country: r.as_country ? String(r.as_country) : undefined,
		cidrs: Array.isArray(r.as_range) ? r.as_range.map(String) : undefined,
	}));

	let persistedAssets = 0;
	if (input.store && input.taskId != null && input.persistAssets !== false && records.length > 0) {
		const cidrs: Array<{ cidr: string; asn?: string; org?: string }> = [];
		for (const r of records) {
			for (const c of r.cidrs ?? []) {
				if (isTargetAllowedInTask(input.store, input.taskId, c)) {
					cidrs.push({ cidr: c, asn: r.asn, org: r.org });
				}
			}
		}
		if (cidrs.length > 0) {
			const inserted: AssetNode[] = input.store.upsertAssets(
				cidrs.map((c) => ({
					taskId: input.taskId!,
					kind: "cidr" as const,
					value: c.cidr,
					label: [c.asn, c.org].filter(Boolean).join(" ") || "asnmap",
					metadata: { asn: c.asn, org: c.org },
					source: "asnmap",
				})),
			);
			persistedAssets = inserted.length;
		}
	}
	return { tool: "asnmap", ...raw, records, persistedAssets };
}

// ── 8. cdncheck ────────────────────────────────────────────────────────────

export interface CdncheckRecord {
	input: string;
	ip?: string;
	cdn?: boolean;
	cdnName?: string;
	waf?: boolean;
	wafName?: string;
	cloud?: boolean;
	cloudName?: string;
}

export async function runCdncheck(input: {
	targets: string[];
	timeoutSec?: number;
	binaryOverride?: string;
}): Promise<PdtmRunResult<CdncheckRecord>> {
	const targets = input.targets.map((t) => validatePdtmArg(t, "target"));
	if (targets.length === 0) throw new Error("cdncheck requires at least one target");
	const raw = await runPdtmJsonl<Record<string, unknown>>({
		tool: "cdncheck",
		args: ["-jsonl", "-silent", "-resp"],
		stdinLines: targets,
		timeoutMs: (input.timeoutSec ?? 45) * 1000,
		binaryOverride: input.binaryOverride,
	});
	const records: CdncheckRecord[] = raw.records.map((r) => ({
		input: String(r.input ?? ""),
		ip: r.ip ? String(r.ip) : undefined,
		cdn: Boolean(r.cdn),
		cdnName: r.cdn_name ? String(r.cdn_name) : undefined,
		waf: Boolean(r.waf),
		wafName: r.waf_name ? String(r.waf_name) : undefined,
		cloud: Boolean(r.cloud),
		cloudName: r.cloud_name ? String(r.cloud_name) : undefined,
	}));
	return { tool: "cdncheck", ...raw, records, persistedAssets: 0 };
}

// ── 9. urlfinder ───────────────────────────────────────────────────────────

export interface UrlfinderRecord {
	url: string;
	source?: string;
}

export async function runUrlfinder(input: {
	domain: string;
	timeoutSec?: number;
	store?: TenguStore;
	taskId?: number;
	persistAssets?: boolean;
	binaryOverride?: string;
}): Promise<PdtmRunResult<UrlfinderRecord>> {
	const domain = validatePdtmArg(input.domain, "domain");
	const raw = await runPdtmJsonl<Record<string, unknown>>({
		tool: "urlfinder",
		args: ["-d", domain, "-jsonl", "-silent"],
		timeoutMs: (input.timeoutSec ?? 60) * 1000,
		binaryOverride: input.binaryOverride,
	});
	const records: UrlfinderRecord[] = raw.records
		.map((r) => ({
			url: String(r.url ?? "").trim(),
			source: r.source ? String(r.source) : undefined,
		}))
		.filter((r) => r.url.length > 0);

	let persistedAssets = 0;
	if (input.store && input.taskId != null && input.persistAssets !== false && records.length > 0) {
		const allowed = records.filter((r) => isTargetAllowedInTask(input.store!, input.taskId!, r.url)).slice(0, 500);
		const inserted = input.store.upsertAssets(
			allowed.map((r) => ({
				taskId: input.taskId!,
				kind: "endpoint" as const,
				value: r.url,
				label: r.source ? `urlfinder (${r.source})` : "urlfinder",
				metadata: { source: r.source ?? "urlfinder" },
				source: "urlfinder",
			})),
		);
		persistedAssets = inserted.length;
	}
	return { tool: "urlfinder", ...raw, records, persistedAssets };
}
