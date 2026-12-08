import { isIP } from "node:net";
import { extractHostFromTarget } from "@tengu/ops";
import type { TenguStore } from "@tengu/store";

export interface ServiceFingerprint {
	host: string;
	port: number;
	protocol: string;
	product?: string;
	version?: string;
	serverHeader?: string;
	tech?: string[];
	fingerprint: string;
	shodanQuery: string;
	nucleiHints: string[];
}

export interface ServiceFingerprintShodanInput {
	available?: boolean;
	org?: string;
	asn?: string;
	ports?: number[];
}

export interface ServiceFingerprintInput {
	host: string;
	port: number;
	protocol?: string;
	banner?: string;
	serverHeader?: string;
	techHeaders?: string[] | Record<string, string | undefined>;
	title?: string;
	shodan?: ServiceFingerprintShodanInput;
}

const PORT_PROTOCOLS: Record<number, string> = {
	21: "ftp",
	22: "ssh",
	23: "telnet",
	25: "smtp",
	53: "dns",
	80: "http",
	110: "pop3",
	143: "imap",
	443: "https",
	445: "smb",
	465: "smtps",
	587: "smtp",
	993: "imaps",
	995: "pop3s",
	1433: "mssql",
	1521: "oracle",
	2375: "docker",
	2376: "docker",
	3000: "http",
	3306: "mysql",
	3389: "rdp",
	5432: "postgresql",
	5672: "amqp",
	5900: "vnc",
	6379: "redis",
	8000: "http",
	8080: "http",
	8443: "https",
	8888: "http",
	9200: "elasticsearch",
	11211: "memcached",
	27017: "mongodb",
};

const KNOWN_BANNER_PRODUCTS = [
	"openssh",
	"dropbear",
	"vsftpd",
	"proftpd",
	"pure-ftpd",
	"filezilla",
	"postfix",
	"exim",
	"sendmail",
	"dovecot",
	"nginx",
	"openresty",
	"apache",
	"microsoft-iis",
	"iis",
	"lighttpd",
	"litespeed",
	"caddy",
	"traefik",
	"envoy",
	"haproxy",
	"varnish",
	"squid",
	"tomcat",
	"jetty",
	"jboss",
	"wildfly",
	"weblogic",
	"websphere",
	"glassfish",
	"werkzeug",
	"gunicorn",
	"uvicorn",
	"express",
	"mysql",
	"mariadb",
	"postgresql",
	"redis",
	"mongodb",
	"memcached",
	"elasticsearch",
	"rabbitmq",
	"wordpress",
	"drupal",
	"joomla",
	"jenkins",
	"gitlab",
	"grafana",
	"kibana",
	"prometheus",
	"sonarqube",
	"confluence",
	"jira",
	"sharepoint",
	"exchange",
	"php",
	"cloudflare",
] as const;

const PRODUCT_NUCLEI_ALIASES: Record<string, string[]> = {
	"microsoft-iis": ["iis", "microsoft-iis"],
	httpd: ["apache"],
	"apache-httpd": ["apache"],
	openresty: ["nginx", "openresty"],
	mariadb: ["mysql", "mariadb"],
	"apache-tomcat": ["tomcat", "apache"],
};

function normalizeToken(raw: string): string {
	return raw
		.trim()
		.toLowerCase()
		.replace(/\s+/g, "-")
		.replace(/[^a-z0-9._-]/g, "");
}

function normalizeVersion(raw: string): string {
	return raw
		.trim()
		.toLowerCase()
		.replace(/^v(?=\d)/, "")
		.replace(/[^a-z0-9._+-]/g, "");
}

function inferProtocol(port: number, rawProtocol?: string): string {
	const cleaned = rawProtocol?.trim().toLowerCase();
	if (cleaned && /^[a-z0-9+.-]+$/.test(cleaned)) {
		return cleaned;
	}
	return PORT_PROTOCOLS[port] ?? "tcp";
}

function parseProductVersionToken(raw: string): { product?: string; version?: string } {
	const trimmed = raw.trim();
	if (!trimmed) return {};

	// Strip "HTTP Server:" prefix if passed from banner grabbers
	const stripped = trimmed.replace(/^http\s+server\s*:\s*/i, "").trim();

	// SSH banner: SSH-2.0-OpenSSH_9.2p1 Debian-...
	const sshMatch = stripped.match(/^ssh-[\d.]+-([a-z0-9.-]+)[_/-](\d[a-z0-9._-]*)/i);
	if (sshMatch?.[1]) {
		return {
			product: normalizeToken(sshMatch[1]),
			version: sshMatch[2] ? normalizeVersion(sshMatch[2]) : undefined,
		};
	}

	// Standard product/version (e.g. "nginx/1.24.0", "Apache/2.4.57 (Ubuntu)", "Microsoft-IIS/10.0")
	const slashMatch = stripped.match(/^([a-z][a-z0-9._-]{1,40})\/(\d[a-z0-9._-]*)/i);
	if (slashMatch?.[1]) {
		return {
			product: normalizeToken(slashMatch[1]),
			version: slashMatch[2] ? normalizeVersion(slashMatch[2]) : undefined,
		};
	}

	// Jetty(9.4.43.v20210629) or product(version)
	const parenMatch = stripped.match(/^([a-z][a-z0-9._-]{1,40})\((\d[a-z0-9._-]*)\)/i);
	if (parenMatch?.[1]) {
		return {
			product: normalizeToken(parenMatch[1]),
			version: parenMatch[2] ? normalizeVersion(parenMatch[2]) : undefined,
		};
	}

	// httpx tech format "Nginx:1.24.0"
	const colonMatch = stripped.match(/^([a-z][a-z0-9 ._-]{1,40}):(\d[a-z0-9._-]*)$/i);
	if (colonMatch?.[1]) {
		return {
			product: normalizeToken(colonMatch[1]),
			version: colonMatch[2] ? normalizeVersion(colonMatch[2]) : undefined,
		};
	}

	// Known product name inside a longer banner (e.g. "220 (vsFTPd 3.0.5)", "220 ProFTPD 1.3.8 Server")
	const lower = stripped.toLowerCase();
	for (const known of KNOWN_BANNER_PRODUCTS) {
		const escaped = known.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
		const re = new RegExp(`(?:^|[^a-z0-9])${escaped}(?:[\\s/_-]+v?(\\d+(?:\\.\\d+)*(?:[a-z0-9._-]*)?))?(?=$|[^a-z0-9])`, "i");
		const m = lower.match(re);
		if (m) {
			return {
				product: known,
				version: m[1] ? normalizeVersion(m[1]) : undefined,
			};
		}
	}

	// Single clean server token without version (e.g. "cloudflare", "nginx", "Express")
	if (/^[a-z][a-z0-9._-]{1,32}$/i.test(stripped)) {
		return { product: normalizeToken(stripped) };
	}

	return {};
}

function normalizeTechHeaders(
	techHeaders?: string[] | Record<string, string | undefined>,
): { tech: string[]; firstParsed: { product?: string; version?: string }; headerServer?: string } {
	const techSet = new Set<string>();
	let firstParsed: { product?: string; version?: string } = {};
	let headerServer: string | undefined;

	const addTechItem = (raw: string) => {
		const cleaned = raw.trim();
		if (!cleaned) return;
		const parsed = parseProductVersionToken(cleaned);
		if (parsed.product) {
			techSet.add(parsed.version ? `${parsed.product}/${parsed.version}` : parsed.product);
			if (!firstParsed.product) firstParsed = parsed;
		} else {
			const norm = normalizeToken(cleaned);
			if (norm) techSet.add(norm);
		}
	};

	if (Array.isArray(techHeaders)) {
		for (const item of techHeaders) {
			if (typeof item === "string") addTechItem(item);
		}
	} else if (techHeaders && typeof techHeaders === "object") {
		for (const [k, v] of Object.entries(techHeaders)) {
			if (!v || !v.trim()) continue;
			const key = k.trim().toLowerCase();
			if (key === "server" && !headerServer) {
				headerServer = v.trim();
			}
			if (
				key === "server" ||
				key === "x-powered-by" ||
				key === "x-generator" ||
				key === "x-aspnet-version" ||
				key === "x-aspnetmvc-version" ||
				key === "x-drupal-cache" ||
				key === "x-runtime"
			) {
				for (const part of v.split(/[;,]/)) {
					addTechItem(part);
				}
			}
		}
	}

	return {
		tech: [...techSet].slice(0, 12),
		firstParsed,
		headerServer,
	};
}

function quoteShodanValue(value: string): string {
	const cleaned = value.trim().replace(/"/g, "");
	if (!cleaned) return "";
	return /[\s:/()]/.test(cleaned) ? `"${cleaned}"` : cleaned;
}

function buildShodanQuery(params: {
	host: string;
	port: number;
	protocol: string;
	product?: string;
	version?: string;
	serverHeader?: string;
	title?: string;
	shodan?: ServiceFingerprintShodanInput;
}): string {
	const parts: string[] = [];

	if (params.product) {
		parts.push(`product:${quoteShodanValue(params.product)}`);
		if (params.version) {
			parts.push(`version:${quoteShodanValue(params.version)}`);
		}
		if (params.port > 0) {
			parts.push(`port:${params.port}`);
		}
		return parts.join(" ");
	}

	if (params.serverHeader) {
		parts.push(`http.server:${quoteShodanValue(params.serverHeader)}`);
		if (params.port > 0) parts.push(`port:${params.port}`);
		return parts.join(" ");
	}

	if (params.title && (params.protocol === "http" || params.protocol === "https")) {
		parts.push(`http.title:${quoteShodanValue(params.title.slice(0, 80))}`);
		if (params.port > 0) parts.push(`port:${params.port}`);
		return parts.join(" ");
	}

	if (params.host) {
		if (isIP(params.host) !== 0) {
			parts.push(`ip:${params.host}`);
		} else {
			parts.push(`hostname:${params.host}`);
		}
	}
	if (params.port > 0) {
		parts.push(`port:${params.port}`);
	}
	if (params.shodan?.available && params.shodan.asn) {
		parts.push(`asn:${quoteShodanValue(params.shodan.asn)}`);
	}
	return parts.join(" ") || `port:${params.port}`;
}

function buildNucleiHints(params: {
	protocol: string;
	product?: string;
	tech: string[];
}): string[] {
	const hints = new Set<string>();

	const addProductHints = (prod: string) => {
		const base = normalizeToken(prod.split("/")[0] ?? prod);
		if (!base) return;
		const aliases = PRODUCT_NUCLEI_ALIASES[base];
		if (aliases) {
			for (const a of aliases) {
				hints.add(a);
				hints.add(`tech:${a}`);
			}
		} else {
			hints.add(base);
			hints.add(`tech:${base}`);
		}
	};

	if (params.product) {
		addProductHints(params.product);
	}

	for (const t of params.tech) {
		const base = normalizeToken(t.split("/")[0] ?? t);
		if (base) hints.add(base);
	}

	if (hints.size === 0) {
		if (params.protocol && params.protocol !== "tcp") {
			hints.add(params.protocol);
		}
		hints.add("generic");
	}

	return [...hints].slice(0, 8);
}

/**
 * Deterministically builds normalized, neutral service fingerprints from active/passive
 * service observations (naabu, httpx, banner grabs, Shodan).
 *
 * Fingerprints stay neutral (honeypot detection remains in `honeypot.ts`).
 */
export function buildServiceFingerprints(services: ServiceFingerprintInput[]): ServiceFingerprint[] {
	const results: ServiceFingerprint[] = [];
	const seen = new Set<string>();

	for (const svc of services) {
		const host = extractHostFromTarget(svc.host) ?? svc.host.trim().toLowerCase();
		const port = Number(svc.port);
		if (!host || !Number.isFinite(port) || port < 1 || port > 65535) continue;

		const protocol = inferProtocol(port, svc.protocol);
		const { tech, firstParsed: techParsed, headerServer } = normalizeTechHeaders(svc.techHeaders);
		const serverHeader = (svc.serverHeader ?? headerServer)?.trim() || undefined;

		const serverParsed = serverHeader ? parseProductVersionToken(serverHeader) : {};
		const bannerParsed = svc.banner ? parseProductVersionToken(svc.banner) : {};

		const product = serverParsed.product ?? bannerParsed.product ?? techParsed.product;
		const version =
			(serverParsed.product ? serverParsed.version : undefined) ??
			(bannerParsed.product && (!product || bannerParsed.product === product) ? bannerParsed.version : undefined) ??
			(techParsed.product && (!product || techParsed.product === product) ? techParsed.version : undefined);

		const fingerprint = product
			? version
				? `${product}/${version}`
				: product
			: tech[0]
				? tech[0]
				: `${protocol}:${port}`;

		const dedupeKey = `${host}:${port}:${protocol}:${fingerprint}`;
		if (seen.has(dedupeKey)) continue;
		seen.add(dedupeKey);

		const shodanQuery = buildShodanQuery({
			host,
			port,
			protocol,
			product,
			version,
			serverHeader,
			title: svc.title,
			shodan: svc.shodan,
		});

		const nucleiHints = buildNucleiHints({
			protocol,
			product,
			tech,
		});

		results.push({
			host,
			port,
			protocol,
			...(product ? { product } : {}),
			...(version ? { version } : {}),
			...(serverHeader ? { serverHeader } : {}),
			...(tech.length > 0 ? { tech } : {}),
			fingerprint,
			shodanQuery,
			nucleiHints,
		});
	}

	return results;
}

function isServiceFingerprintRecord(raw: unknown): raw is ServiceFingerprint {
	if (!raw || typeof raw !== "object") return false;
	const r = raw as Record<string, unknown>;
	return (
		typeof r.host === "string" &&
		typeof r.port === "number" &&
		typeof r.protocol === "string" &&
		typeof r.fingerprint === "string" &&
		typeof r.shodanQuery === "string" &&
		Array.isArray(r.nucleiHints)
	);
}

/**
 * Persists service fingerprints using existing store primitives (no new store table):
 * 1. Records deduplicated `service_fingerprint` fact nodes (`kind: "fact"`).
 * 2. Attaches `metadata.serviceFingerprints` onto matching assets in the Asset Graph.
 */
export function persistServiceFingerprints(
	store: TenguStore,
	taskId: number,
	fingerprints: ServiceFingerprint[],
): { factNodeIds: number[]; updatedAssetIds: number[] } {
	if (fingerprints.length === 0) return { factNodeIds: [], updatedAssetIds: [] };

	const task = store.getTask(taskId);
	const allAssets = store.listAssets({ taskId });
	const existingFacts = store.listExplorationNodes({ taskId, kind: "fact", limit: 200 }).nodes;

	const existingKeys = new Set<string>();
	for (const node of existingFacts) {
		const payload = (node.payload ?? {}) as Record<string, unknown>;
		if (payload.type !== "service_fingerprint") continue;
		const key = `${String(payload.host ?? "").toLowerCase()}:${Number(payload.port ?? 0)}:${String(payload.fingerprint ?? "").toLowerCase()}`;
		existingKeys.add(key);
	}

	const factNodeIds: number[] = [];
	const byHost = new Map<string, ServiceFingerprint[]>();

	for (const fp of fingerprints) {
		const list = byHost.get(fp.host) ?? [];
		list.push(fp);
		byHost.set(fp.host, list);

		const key = `${fp.host.toLowerCase()}:${fp.port}:${fp.fingerprint.toLowerCase()}`;
		if (existingKeys.has(key)) continue;
		existingKeys.add(key);

		const matchedAssetIds = allAssets
			.filter((a) => extractHostFromTarget(a.value) === fp.host)
			.map((a) => a.id);

		const summary =
			`Service fingerprint [${fp.host}:${fp.port}/${fp.protocol}]: ${fp.fingerprint} | nuclei: ${fp.nucleiHints.join(", ")} | shodan: ${fp.shodanQuery}`.slice(
				0,
				320,
			);

		const factNode = store.addExplorationNode({
			taskId,
			kind: "fact",
			state: "open",
			summary,
			assetIds: matchedAssetIds,
			workerId: "",
			payload: {
				type: "service_fingerprint",
				...fp,
			},
		});
		factNodeIds.push(factNode.id);
	}

	// Update matching assets' metadata.serviceFingerprints (keyed by "<port>/<protocol>")
	const updatedAssetIds: number[] = [];
	const assetUpdates = [];
	for (const asset of allAssets) {
		const host = extractHostFromTarget(asset.value);
		if (!host) continue;
		const hostFps = byHost.get(host);
		if (!hostFps || hostFps.length === 0) continue;

		const existingMeta = (asset.metadata ?? {}) as Record<string, unknown>;
		const existingMap =
			existingMeta.serviceFingerprints && typeof existingMeta.serviceFingerprints === "object"
				? { ...(existingMeta.serviceFingerprints as Record<string, ServiceFingerprint>) }
				: {};

		for (const fp of hostFps) {
			existingMap[`${fp.port}/${fp.protocol}`] = fp;
		}

		assetUpdates.push({
			companyId: asset.companyId ?? task?.companyId ?? null,
			taskId: asset.taskId ?? taskId,
			kind: asset.kind,
			value: asset.value,
			label: asset.label,
			metadata: {
				...existingMeta,
				serviceFingerprints: existingMap,
			},
			source: asset.source,
		});
	}

	if (assetUpdates.length > 0) {
		const upserted = store.upsertAssets(assetUpdates);
		for (const u of upserted) updatedAssetIds.push(u.id);
	}

	return { factNodeIds, updatedAssetIds };
}

/**
 * Looks up the most recently recorded ServiceFingerprint for a (host, port) in the store.
 * Stateless and safe: returns null when store or taskId is omitted or no fingerprint exists.
 */
export function lookupServiceFingerprint(
	store: TenguStore | undefined,
	taskId: number | undefined,
	host: string,
	port: number,
): ServiceFingerprint | null {
	if (!store || taskId == null) return null;
	const normHost = extractHostFromTarget(host) ?? host.trim().toLowerCase();
	if (!normHost || !Number.isFinite(port)) return null;

	// 1. Check recorded service_fingerprint facts (most recent match)
	const facts = store.listExplorationNodes({ taskId, kind: "fact", limit: 200 }).nodes;
	let matched: ServiceFingerprint | null = null;
	for (const node of facts) {
		const payload = (node.payload ?? {}) as Record<string, unknown>;
		if (payload.type !== "service_fingerprint") continue;
		if (String(payload.host ?? "").toLowerCase() === normHost && Number(payload.port) === port) {
			if (isServiceFingerprintRecord(payload)) {
				matched = {
					host: payload.host,
					port: payload.port,
					protocol: payload.protocol,
					...(payload.product ? { product: payload.product } : {}),
					...(payload.version ? { version: payload.version } : {}),
					...(payload.serverHeader ? { serverHeader: payload.serverHeader } : {}),
					...(Array.isArray(payload.tech) ? { tech: [...payload.tech] } : {}),
					fingerprint: payload.fingerprint,
					shodanQuery: payload.shodanQuery,
					nucleiHints: [...payload.nucleiHints],
				};
			}
		}
	}
	if (matched) return matched;

	// 2. Fallback to asset metadata.serviceFingerprints
	for (const asset of store.listAssets({ taskId })) {
		if (extractHostFromTarget(asset.value) !== normHost) continue;
		const fps = (asset.metadata as Record<string, unknown> | undefined)?.serviceFingerprints;
		if (!fps || typeof fps !== "object") continue;
		for (const fp of Object.values(fps as Record<string, unknown>)) {
			if (isServiceFingerprintRecord(fp) && fp.port === port) {
				return fp;
			}
		}
	}

	return null;
}

/**
 * Lists all recorded ServiceFingerprints for a task, optionally filtered by host.
 */
export function listServiceFingerprints(
	store: TenguStore | undefined,
	taskId: number | undefined,
	host?: string,
): ServiceFingerprint[] {
	if (!store || taskId == null) return [];
	const normHost = host ? (extractHostFromTarget(host) ?? host.trim().toLowerCase()) : undefined;
	const byKey = new Map<string, ServiceFingerprint>();

	const facts = store.listExplorationNodes({ taskId, kind: "fact", limit: 200 }).nodes;
	for (const node of facts) {
		const payload = (node.payload ?? {}) as Record<string, unknown>;
		if (payload.type !== "service_fingerprint" || !isServiceFingerprintRecord(payload)) continue;
		if (normHost && payload.host.toLowerCase() !== normHost) continue;
		byKey.set(`${payload.host.toLowerCase()}:${payload.port}:${payload.protocol}`, {
			host: payload.host,
			port: payload.port,
			protocol: payload.protocol,
			...(payload.product ? { product: payload.product } : {}),
			...(payload.version ? { version: payload.version } : {}),
			...(payload.serverHeader ? { serverHeader: payload.serverHeader } : {}),
			...(Array.isArray(payload.tech) ? { tech: [...payload.tech] } : {}),
			fingerprint: payload.fingerprint,
			shodanQuery: payload.shodanQuery,
			nucleiHints: [...payload.nucleiHints],
		});
	}

	return [...byKey.values()];
}
