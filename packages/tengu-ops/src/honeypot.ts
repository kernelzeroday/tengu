import { createHash } from "node:crypto";
import { resolve4 } from "node:dns/promises";
import { isIP } from "node:net";
import { createConnection } from "node:net";
import { runNaabu, runTlsx } from "./pdtm-ops.ts";
import { runShodanCli, type ShodanLookupResult } from "./shodan-ops.ts";

export interface HoneypotBanner {
	port: number;
	banner: string;
	productHint?: string;
}

export interface HoneypotShodanFacts {
	available: boolean;
	ip?: string;
	ports: number[];
	openPorts: number;
	org?: string;
	asn?: string;
	country?: string;
	city?: string;
	hostnames: string[];
	httpTitle?: string;
	os?: string;
	rawExcerpt?: string;
}

export interface HoneypotObservation {
	host: string;
	resolvedIp?: string;
	ports: number[];
	portBreadth: { openCount: number; sampleSize: number; ratio: number };
	staticReply: { identicalBodies: number; totalVariants: number; statuses: number[] };
	serviceCoherence: string[];
	coherenceMismatches: number;
	banners: HoneypotBanner[];
	httpBodies: string[];
	httpxTech?: string[];
	iocKeywords: string[];
	shodan: HoneypotShodanFacts;
	fetchErrors: string[];
	missingSignals: string[];
	fetchedAt: string;
}

export interface HoneypotGatherDeps {
	resolveDns?: (host: string, timeoutMs: number) => Promise<string | undefined>;
	shodanHost?: (ip: string, timeoutSec: number) => Promise<ShodanLookupResult>;
	naabuTopPorts?: (
		host: string,
		topPorts: number,
		timeoutSec: number,
	) => Promise<{ available: boolean; ports: number[]; error?: string }>;
	tlsxProbe?: (
		target: string,
		timeoutSec: number,
	) => Promise<{ available: boolean; cn?: string; issuer?: string; tlsVersion?: string; error?: string }>;
	httpFetch?: (
		url: string,
		timeoutMs: number,
	) => Promise<{ status: number; headers: Record<string, string>; body: string }>;
	grabBanner?: (host: string, port: number, timeoutMs: number) => Promise<string>;
}

export interface GatherHoneypotOptions {
	/** Overall per-host wall-clock budget in milliseconds. Default: 15000. */
	budgetMs?: number;
	/** Optional preferred base URL (e.g. https://example.com:8443) for HTTP static-reply probes. */
	baseUrl?: string;
	/** Number of top ports to sample with naabu. Default: 20. */
	portSampleSize?: number;
	/** Optional httpx detected tech labels (e.g. from prior httpx_probe) to include in IOC token scanning. */
	httpxTech?: string[];
	/** Optional dependency overrides (primarily for unit tests). */
	deps?: HoneypotGatherDeps;
}

/**
 * Known public honeypot software names / signature keywords used as deterministic
 * observations handed to the LLM (not hard verdict rules).
 */
export const KNOWN_HONEYPOT_TOKENS = [
	"cowrie",
	"kippo",
	"dionaea",
	"nepenthes",
	"conpot",
	"glastopf",
	"honeyd",
	"honeypy",
	"opencanary",
	"canarytoken",
	"hfish",
	"t-pot",
	"honeypot",
	"tarpit",
	"ihoneypot",
	"g-net",
] as const;

/**
 * Scans arbitrary text (banner, HTTP body, httpx tech string, Shodan excerpt, etc.)
 * for known honeypot software fingerprint tokens. Returns deduplicated lowercase tokens.
 */
export function extractHoneypotTokens(text: string): string[] {
	if (!text) return [];
	const lower = text.toLowerCase();
	const found: string[] = [];
	for (const token of KNOWN_HONEYPOT_TOKENS) {
		if (lower.includes(token)) found.push(token);
	}
	return found;
}

/**
 * Extracts a normalized bare hostname or IP from a URL, host:port, or domain/IP string.
 * Returns null if the input does not represent a probeable host (e.g. CIDR or empty).
 */
export function extractHostFromTarget(raw: string): string | null {
	const trimmed = raw.trim();
	if (!trimmed) return null;
	// Skip CIDR ranges (not a single host)
	if (/\/\d{1,3}$/.test(trimmed) && !/^https?:\/\//i.test(trimmed)) return null;

	let candidate = trimmed;
	if (/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) {
		try {
			candidate = new URL(candidate).hostname;
		} catch {
			return null;
		}
	} else {
		// Strip path if any
		const slashIdx = candidate.indexOf("/");
		if (slashIdx !== -1) candidate = candidate.slice(0, slashIdx);
		// Handle bracketed IPv6 [::1]:8080
		if (candidate.startsWith("[")) {
			const end = candidate.indexOf("]");
			if (end === -1) return null;
			candidate = candidate.slice(1, end);
		} else if ((candidate.match(/:/g) ?? []).length === 1) {
			// host:port
			candidate = candidate.slice(0, candidate.lastIndexOf(":"));
		}
	}

	candidate = candidate.replace(/^\*\./, "").replace(/\.$/, "").trim().toLowerCase();
	if (!candidate) return null;
	if (isIP(candidate) !== 0) return candidate;
	if (/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i.test(candidate)) {
		return candidate;
	}
	return null;
}

/**
 * Parses `shodan host <IP>` CLI stdout into structured passive facts.
 * Note: `shodan honeyscore` is deprecated and never invoked.
 */
export function parseShodanHostOutput(
	stdout: string,
	discoveredPorts: number[] = [],
	discoveredHostnames: string[] = [],
	ip?: string,
): HoneypotShodanFacts {
	const text = stdout ?? "";
	if (!text.trim()) {
		return {
			available: false,
			ip,
			ports: [],
			openPorts: 0,
			hostnames: [],
		};
	}

	const getField = (label: string): string | undefined => {
		const re = new RegExp(`^\\s*${label}\\s*:\\s*(.+)$`, "im");
		const m = text.match(re);
		const val = m?.[1]?.trim();
		return val && val.length > 0 ? val : undefined;
	};

	const org = getField("Organization");
	const asn = getField("ASN");
	const country = getField("Country");
	const city = getField("City");
	const os = getField("Operating System") ?? getField("OS");
	const hostnamesLine = getField("Hostnames");
	const numPortsLine = getField("Number of open ports");
	const titleMatch = text.match(/HTTP title:\s*(.+)/i);
	const httpTitle = titleMatch?.[1]?.trim() || undefined;

	const hostnames = new Set<string>(discoveredHostnames.map((h) => h.toLowerCase()));
	if (hostnamesLine) {
		for (const part of hostnamesLine.split(/[;,\s]+/)) {
			const clean = part.trim().toLowerCase();
			if (clean && !/^\d+\.\d+\.\d+\.\d+$/.test(clean)) hostnames.add(clean);
		}
	}

	const ports = new Set<number>(discoveredPorts.filter((p) => Number.isFinite(p) && p >= 1 && p <= 65535));
	for (const m of text.matchAll(/(?:^|\s)(\d{1,5})\/(?:tcp|udp)\b/gim)) {
		const p = Number(m[1]);
		if (p >= 1 && p <= 65535) ports.add(p);
	}

	const sortedPorts = [...ports].sort((a, b) => a - b);
	const declaredCount = numPortsLine ? Number.parseInt(numPortsLine, 10) : Number.NaN;
	const openPorts = Number.isFinite(declaredCount) ? Math.max(declaredCount, sortedPorts.length) : sortedPorts.length;

	return {
		available: true,
		ip,
		ports: sortedPorts,
		openPorts,
		org,
		asn,
		country,
		city,
		hostnames: [...hostnames].slice(0, 50),
		httpTitle: httpTitle?.slice(0, 200),
		os: os?.slice(0, 120),
		rawExcerpt: text.slice(0, 1500),
	};
}

function extractIocKeywords(sources: string[]): string[] {
	return extractHoneypotTokens(sources.filter(Boolean).join("\n"));
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
	return new Promise<T>((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error(label)), Math.max(100, timeoutMs));
		timer.unref?.();
		promise.then(
			(val) => {
				clearTimeout(timer);
				resolve(val);
			},
			(err) => {
				clearTimeout(timer);
				reject(err);
			},
		);
	});
}

async function defaultResolveDns(host: string, timeoutMs: number): Promise<string | undefined> {
	if (isIP(host) !== 0) return host;
	try {
		const ips = await withTimeout(resolve4(host), timeoutMs, "dns_timeout");
		return ips[0];
	} catch {
		return undefined;
	}
}

async function defaultHttpFetch(
	url: string,
	timeoutMs: number,
): Promise<{ status: number; headers: Record<string, string>; body: string }> {
	const ac = new AbortController();
	const timer = setTimeout(() => ac.abort(), Math.max(500, timeoutMs));
	timer.unref?.();
	try {
		const res = await fetch(url, {
			method: "GET",
			redirect: "follow",
			signal: ac.signal,
			headers: { "user-agent": "Tengu-Preflight/1.0" },
		});
		const text = (await res.text()).slice(0, 8_192);
		const headers: Record<string, string> = {};
		res.headers.forEach((v, k) => {
			headers[k.toLowerCase()] = v;
		});
		return { status: res.status, headers, body: text };
	} finally {
		clearTimeout(timer);
	}
}

async function defaultGrabBanner(host: string, port: number, timeoutMs: number): Promise<string> {
	return new Promise<string>((resolve) => {
		let settled = false;
		let chunks = "";
		const socket = createConnection({ host, port });
		const finish = () => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			try {
				socket.destroy();
			} catch {
				// ignore
			}
			resolve(chunks.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, " ").trim().slice(0, 256));
		};
		const timer = setTimeout(finish, Math.max(400, timeoutMs));
		timer.unref?.();
		socket.on("data", (buf: Buffer) => {
			chunks += buf.toString("utf8");
			if (chunks.length >= 256 || chunks.includes("\n")) finish();
		});
		socket.on("error", finish);
		socket.on("end", finish);
		socket.on("close", finish);
	});
}

function checkBannerCoherence(port: number, banner: string): { note: string; mismatch: boolean; productHint?: string } {
	const clean = banner.trim();
	const lower = clean.toLowerCase();
	if (!clean) {
		return { note: `port ${port} accepted TCP with no immediate banner`, mismatch: false };
	}
	const looksHttp = lower.startsWith("http/") || lower.includes("<html");
	if (port === 22) {
		if (lower.startsWith("ssh-")) {
			return { note: `port 22 returned SSH banner (${clean.slice(0, 60)})`, mismatch: false, productHint: clean.slice(0, 60) };
		}
		return { note: `port 22 expected SSH banner but returned: ${clean.slice(0, 60)}`, mismatch: true };
	}
	if (port === 21) {
		if (/^220[\s-]/.test(clean) && !looksHttp) {
			return { note: `port 21 returned FTP 220 banner`, mismatch: false, productHint: clean.slice(0, 60) };
		}
		return { note: `port 21 expected FTP 220 banner but returned: ${clean.slice(0, 60)}`, mismatch: true };
	}
	if (port === 25 || port === 587) {
		if (/^220[\s-]/.test(clean) && !looksHttp) {
			return { note: `port ${port} returned SMTP 220 banner`, mismatch: false, productHint: clean.slice(0, 60) };
		}
		return { note: `port ${port} expected SMTP banner but returned: ${clean.slice(0, 60)}`, mismatch: true };
	}
	if ((port === 3306 || port === 5432 || port === 6379) && looksHttp) {
		return { note: `port ${port} (database port) unexpectedly returned HTTP/HTML`, mismatch: true };
	}
	return { note: `port ${port} banner: ${clean.slice(0, 60)}`, mismatch: false, productHint: clean.slice(0, 60) };
}

function computeStaticReplyStats(
	responses: Array<{ path: string; status: number; body: string }>,
): { identicalBodies: number; totalVariants: number; statuses: number[] } {
	const totalVariants = responses.length;
	const statuses = responses.map((r) => r.status);
	if (totalVariants < 2) {
		return { identicalBodies: 0, totalVariants, statuses };
	}

	const groupCounts = new Map<string, number>();
	for (const r of responses) {
		const trimmed = r.body.trim();
		// Ignore identical empty error bodies (e.g. empty 404s) to avoid false positives;
		// count non-empty bodies (>= 16 chars) OR any HTTP 200 body.
		if (trimmed.length < 16 && r.status !== 200) continue;
		const digest = createHash("sha256").update(r.body).digest("hex");
		groupCounts.set(digest, (groupCounts.get(digest) ?? 0) + 1);
	}

	let maxIdentical = 0;
	for (const count of groupCounts.values()) {
		if (count > maxIdentical) maxIdentical = count;
	}
	return {
		identicalBodies: maxIdentical >= 2 ? maxIdentical : 0,
		totalVariants,
		statuses,
	};
}

/**
 * Deterministic honeypot signal gatherer (no LLM).
 * Bounded by `budgetMs` (default ~15s), fail-open: never throws, records all
 * errors and missing signal names so downstream assessment can grade `unknown`
 * honestly when observations fail.
 */
export async function gatherHoneypotObservation(
	rawTarget: string,
	options: GatherHoneypotOptions = {},
): Promise<HoneypotObservation> {
	const startedAt = Date.now();
	const budgetMs = Math.max(1_000, Math.min(30_000, options.budgetMs ?? 15_000));
	const sampleSize = Math.max(5, Math.min(100, options.portSampleSize ?? 20));
	const host = extractHostFromTarget(rawTarget) ?? rawTarget.trim();
	const fetchedAt = new Date().toISOString();

	const obs: HoneypotObservation = {
		host,
		ports: [],
		portBreadth: { openCount: 0, sampleSize: 0, ratio: 0 },
		staticReply: { identicalBodies: 0, totalVariants: 0, statuses: [] },
		serviceCoherence: [],
		coherenceMismatches: 0,
		banners: [],
		httpBodies: [],
		httpxTech: options.httpxTech && options.httpxTech.length > 0 ? [...options.httpxTech] : undefined,
		iocKeywords: [],
		shodan: {
			available: false,
			ports: [],
			openPorts: 0,
			hostnames: [],
		},
		fetchErrors: [],
		missingSignals: [],
		fetchedAt,
	};

	if (!host) {
		obs.fetchErrors.push("invalid_host");
		obs.missingSignals.push("dns", "shodan", "naabu", "http");
		return obs;
	}

	const remainingMs = () => Math.max(0, budgetMs - (Date.now() - startedAt));

	const deps = options.deps ?? {};
	const resolveDnsFn = deps.resolveDns ?? defaultResolveDns;
	const shodanHostFn =
		deps.shodanHost ??
		((ip: string, timeoutSec: number) => runShodanCli({ action: "host", target: ip, timeoutSec }));
	const naabuFn =
		deps.naabuTopPorts ??
		(async (targetHost: string, topPorts: number, timeoutSec: number) => {
			const res = await runNaabu({
				targets: [targetHost],
				topPorts: String(topPorts),
				timeoutSec,
				persistAssets: false,
			});
			if (!res.available) {
				return { available: false, ports: [], error: res.stderr || "naabu unavailable" };
			}
			const ports = [...new Set(res.records.map((r) => r.port).filter((p) => p > 0 && p <= 65535))].sort(
				(a, b) => a - b,
			);
			return { available: true, ports, error: res.exitCode !== 0 && ports.length === 0 ? res.stderr : undefined };
		});
	const tlsxFn =
		deps.tlsxProbe ??
		(async (target: string, timeoutSec: number) => {
			const res = await runTlsx({
				targets: [target],
				timeoutSec,
				persistAssets: false,
			});
			if (!res.available) return { available: false, error: res.stderr || "tlsx unavailable" };
			const rec = res.records[0];
			return {
				available: true,
				cn: rec?.cn,
				issuer: rec?.issuer,
				tlsVersion: rec?.tlsVersion,
			};
		});
	const httpFetchFn = deps.httpFetch ?? defaultHttpFetch;
	const grabBannerFn = deps.grabBanner ?? defaultGrabBanner;

	const work = async (): Promise<void> => {
		// 1. Resolve IP (fast, needed for passive Shodan host lookup)
		if (isIP(host) !== 0) {
			obs.resolvedIp = host;
		} else {
			try {
				obs.resolvedIp = await resolveDnsFn(host, Math.min(2_500, remainingMs()));
				if (!obs.resolvedIp) {
					obs.fetchErrors.push("dns_unresolved");
					obs.missingSignals.push("dns");
				}
			} catch (err) {
				obs.fetchErrors.push(`dns:${err instanceof Error ? err.message : String(err)}`);
				obs.missingSignals.push("dns");
			}
		}

		// 2. Run passive Shodan host lookup, active naabu port breadth, and active HTTP static-reply probes in parallel
		const shodanTask = (async () => {
			const ip = obs.resolvedIp;
			if (!ip) {
				obs.missingSignals.push("shodan");
				return;
			}
			const timeoutSec = Math.max(3, Math.min(8, Math.floor(remainingMs() / 1000)));
			if (timeoutSec < 1) {
				obs.missingSignals.push("shodan");
				return;
			}
			try {
				const res = await withTimeout(shodanHostFn(ip, timeoutSec), timeoutSec * 1000 + 500, "shodan_timeout");
				if (!res.ok) {
					obs.fetchErrors.push(`shodan:${(res.stderr || `exit_${res.exitCode ?? "err"}`).slice(0, 140)}`);
					obs.missingSignals.push("shodan");
					return;
				}
				obs.shodan = parseShodanHostOutput(res.stdout, res.discoveredPorts, res.discoveredHostnames, ip);
				if (!obs.shodan.available) {
					obs.missingSignals.push("shodan");
				}
			} catch (err) {
				obs.fetchErrors.push(`shodan:${err instanceof Error ? err.message : String(err)}`);
				obs.missingSignals.push("shodan");
			}
		})();

		const naabuTask = (async () => {
			const timeoutSec = Math.max(2, Math.min(6, Math.floor(remainingMs() / 1000)));
			try {
				const res = await withTimeout(
					naabuFn(host, sampleSize, timeoutSec),
					timeoutSec * 1000 + 500,
					"naabu_timeout",
				);
				if (!res.available) {
					obs.fetchErrors.push(`naabu:${(res.error || "unavailable").slice(0, 120)}`);
					obs.missingSignals.push("naabu");
					return;
				}
				obs.ports = [...res.ports].sort((a, b) => a - b);
				obs.portBreadth = {
					openCount: obs.ports.length,
					sampleSize,
					ratio: Math.round(Math.min(1, obs.ports.length / sampleSize) * 100) / 100,
				};
				if (res.error) obs.fetchErrors.push(`naabu:${res.error.slice(0, 120)}`);
			} catch (err) {
				obs.fetchErrors.push(`naabu:${err instanceof Error ? err.message : String(err)}`);
				obs.missingSignals.push("naabu");
			}
		})();

		const httpHeaderValues: string[] = [];

		const httpTask = (async () => {
			const baseCandidates: string[] = [];
			if (options.baseUrl && /^https?:\/\//i.test(options.baseUrl)) {
				try {
					baseCandidates.push(new URL(options.baseUrl).origin);
				} catch {
					// ignore invalid baseUrl
				}
			}
			if (baseCandidates.length === 0) {
				baseCandidates.push(`http://${host}`, `https://${host}`);
			}

			const probePaths = ["/", "/favicon.ico", "/.well-known/tengu-probe-check"];
			let activeOrigin: string | null = null;
			const responses: Array<{ path: string; status: number; headers: Record<string, string>; body: string }> = [];

			for (const origin of baseCandidates) {
				const perReqMs = Math.min(3_500, Math.max(800, Math.floor(remainingMs() / 3)));
				if (perReqMs < 400) break;
				try {
					const first = await httpFetchFn(`${origin}${probePaths[0]}`, perReqMs);
					activeOrigin = origin;
					responses.push({ path: probePaths[0]!, ...first });
					break;
				} catch {
					// try next scheme
				}
			}

			if (!activeOrigin) {
				obs.fetchErrors.push("http:unreachable");
				obs.missingSignals.push("http");
				return;
			}

			const restPaths = probePaths.slice(1);
			const restResults = await Promise.allSettled(
				restPaths.map(async (p) => {
					const perReqMs = Math.min(3_000, Math.max(800, Math.floor(remainingMs() / 2)));
					const res = await httpFetchFn(`${activeOrigin}${p}`, perReqMs);
					return { path: p, ...res };
				}),
			);
			for (const r of restResults) {
				if (r.status === "fulfilled") responses.push(r.value);
			}

			obs.staticReply = computeStaticReplyStats(responses);
			for (const r of responses) {
				if (r.body.trim()) {
					obs.httpBodies.push(r.body.slice(0, 800));
				}
				for (const [hk, hv] of Object.entries(r.headers)) {
					if (hv && /^(server|x-powered-by|x-generator|x-aspnet-version|x-honeypot|via)$/i.test(hk)) {
						httpHeaderValues.push(`${hk}: ${hv.slice(0, 120)}`);
					}
				}
			}

			const root = responses[0];
			if (root) {
				const server = root.headers.server || root.headers["x-powered-by"] || "unknown";
				obs.serviceCoherence.push(`HTTP ${root.status} on ${activeOrigin} (server: ${server.slice(0, 60)})`);
				if (root.headers.server) {
					const parsedPort = (() => {
						try {
							const u = new URL(activeOrigin);
							return u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;
						} catch {
							return 80;
						}
					})();
					obs.banners.push({
						port: parsedPort,
						banner: `HTTP Server: ${root.headers.server.slice(0, 120)}`,
						productHint: root.headers.server.slice(0, 60),
					});
				}
				const ct = (root.headers["content-type"] ?? "").toLowerCase();
				const probeResp = responses.find((r) => r.path === "/.well-known/tengu-probe-check");
				if (probeResp && probeResp.status === 200 && root.status === 200 && probeResp.body === root.body && root.body.trim().length >= 16) {
					obs.serviceCoherence.push("Non-existent path returned HTTP 200 with byte-identical body to /");
					obs.coherenceMismatches++;
				}
				if (ct.includes("application/json") && root.body.trim().startsWith("<html")) {
					obs.serviceCoherence.push("Content-Type declares application/json but body is HTML");
					obs.coherenceMismatches++;
				}
			}
		})();

		await Promise.allSettled([shodanTask, naabuTask, httpTask]);

		// 3. Banner grabs on non-HTTP open ports + optional TLS coherence check (within remaining budget)
		const candidatePorts = [...new Set([...obs.ports, ...obs.shodan.ports])];
		const nonHttpPorts = candidatePorts.filter((p) => ![80, 443, 8080, 8443].includes(p)).slice(0, 4);
		const rem = remainingMs();

		if (rem > 1_200) {
			const postTasks: Array<Promise<void>> = [];

			for (const port of nonHttpPorts) {
				postTasks.push(
					(async () => {
						try {
							const banner = await grabBannerFn(host, port, Math.min(1_500, Math.max(400, remainingMs())));
							if (banner) {
								const check = checkBannerCoherence(port, banner);
								obs.banners.push({ port, banner, productHint: check.productHint });
								obs.serviceCoherence.push(check.note);
								if (check.mismatch) obs.coherenceMismatches++;
							}
						} catch {
							// best-effort banner grab
						}
					})(),
				);
			}

			const tlsPort = candidatePorts.find((p) => p === 443 || p === 8443);
			if (tlsPort && rem > 2_000) {
				postTasks.push(
					(async () => {
						try {
							const tls = await withTimeout(
								tlsxFn(`${host}:${tlsPort}`, Math.max(2, Math.min(4, Math.floor(remainingMs() / 1000)))),
								3_500,
								"tlsx_timeout",
							);
							if (tls.available && (tls.cn || tls.issuer || tls.tlsVersion)) {
								obs.serviceCoherence.push(
									`TLS on port ${tlsPort}: ${tls.tlsVersion ?? "tls"} CN=${tls.cn ?? "?"} issuer=${(tls.issuer ?? "?").slice(0, 60)}`,
								);
							}
						} catch {
							// best-effort tlsx
						}
					})(),
				);
			}

			await Promise.allSettled(postTasks);
		}

		// 4. Extract IOC / honeypot fingerprint tokens from collected text (data only — handed to LLM)
		obs.iocKeywords = extractIocKeywords([
			...obs.httpBodies,
			...httpHeaderValues,
			...obs.banners.map((b) => b.banner),
			...obs.banners.map((b) => b.productHint ?? ""),
			...(obs.httpxTech ?? []),
			obs.shodan.httpTitle ?? "",
			obs.shodan.rawExcerpt ?? "",
			obs.shodan.org ?? "",
			obs.shodan.os ?? "",
		]);
	};

	try {
		await withTimeout(work(), budgetMs, "budget_exceeded");
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err);
		if (!obs.fetchErrors.includes(msg)) obs.fetchErrors.push(msg);
	}

	// Deduplicate missingSignals and fetchErrors
	obs.missingSignals = [...new Set(obs.missingSignals)];
	obs.fetchErrors = [...new Set(obs.fetchErrors)];

	return obs;
}
