import type { TenguStore } from "@tengu/store";

/**
 * 1:1 TypeScript port of ARTEX/Pojun `agent/dimension.go`.
 * Canonical attack dimensions for per-(asset, dimension) zero-yield deduplication
 * and deterministic attack-chain continuation.
 */
export const AttackDimensions = {
	RECON: "recon",
	AUTHZ: "authz",
	INJECTION: "injection",
	UPLOAD: "upload",
	SSRF: "ssrf",
	RCE: "rce",
	CRED_REUSE: "cred-reuse",
	DATA_EXPORT: "data-export",
	PAYMENT: "payment",
	PRIVESC: "privesc",
	LATERAL: "lateral",
} as const;

export type AttackDimension = (typeof AttackDimensions)[keyof typeof AttackDimensions];

const DIMENSION_ALIASES: Record<string, AttackDimension> = {
	recon: "recon",
	reconnaissance: "recon",
	enum: "recon",
	enumeration: "recon",
	discovery: "recon",
	authz: "authz",
	authorization: "authz",
	idor: "authz",
	bola: "authz",
	bfla: "authz",
	"broken-access-control": "authz",
	"access-control": "authz",
	injection: "injection",
	sqli: "injection",
	"sql-injection": "injection",
	nosqli: "injection",
	xss: "injection",
	ssti: "injection",
	xxe: "injection",
	upload: "upload",
	"file-upload": "upload",
	lfi: "upload",
	"path-traversal": "upload",
	ssrf: "ssrf",
	"ssrf-probe": "ssrf",
	rce: "rce",
	command: "rce",
	cmdi: "rce",
	exec: "rce",
	deserialization: "rce",
	"cred-reuse": "cred-reuse",
	cred: "cred-reuse",
	credential: "cred-reuse",
	auth: "cred-reuse",
	"auth-bypass": "cred-reuse",
	jwt: "cred-reuse",
	"data-export": "data-export",
	data: "data-export",
	export: "data-export",
	"info-disclosure": "data-export",
	"sensitive-data-exposure": "data-export",
	"sensitive-exposure": "data-export",
	"exposed-file": "data-export",
	payment: "payment",
	pay: "payment",
	checkout: "payment",
	"business-logic": "payment",
	privesc: "privesc",
	"privilege-escalation": "privesc",
	lateral: "lateral",
	pivot: "lateral",
};

const DIMENSION_INFER_RULES: Array<{ dim: AttackDimension; kws: string[] }> = [
	{ dim: "payment", kws: ["payment", "checkout", "wallet", "coupon", "price", "refund", "order state", "balance", "quantity"] },
	{ dim: "cred-reuse", kws: ["credential", "password", "hash", "jwt", "token", "login as", "auth bypass", "default cred", "keepass", ".kdbx"] },
	{ dim: "privesc", kws: ["privilege escalation", "privesc", "admin role", "elevate", "sudo", "root"] },
	{ dim: "lateral", kws: ["lateral", "pivot", "internal network", "intranet"] },
	{ dim: "upload", kws: ["upload", "file-upload", "path traversal", "lfi", "file inclusion", "zip slip"] },
	{ dim: "rce", kws: ["rce", "command execution", "command injection", "cmdi", "deserialization", "ssti", "template injection", "eval"] },
	{ dim: "ssrf", kws: ["ssrf", "metadata", "169.254.169.254", "oob", "callback", "webhook"] },
	{ dim: "injection", kws: ["sqli", "sql injection", "sqlmap", "nosql", "xss", "xxe", "injection", "union select"] },
	{ dim: "data-export", kws: ["export", "dump", "bulk", "pagination", "directory listing", "/ftp", "leak", "disclosure"] },
	{ dim: "authz", kws: ["idor", "bola", "bfla", "authz", "authorization", "cross-account", "other user", "unauthenticated"] },
	{ dim: "recon", kws: ["recon", "enumerate", "crawl", "katana", "js_audit", "subfinder", "fingerprint", "sitemap", "robots.txt"] },
];

export function normalizeDimension(raw: string | undefined | null): AttackDimension | "" {
	const s = String(raw ?? "").toLowerCase().trim();
	if (!s) return "";
	if (DIMENSION_ALIASES[s]) return DIMENSION_ALIASES[s]!;
	for (const part of s.split(/[/,|\s]+/)) {
		if (DIMENSION_ALIASES[part]) return DIMENSION_ALIASES[part]!;
	}
	return "";
}

export function inferDimension(text: string): AttackDimension {
	const lower = String(text ?? "").toLowerCase();
	for (const rule of DIMENSION_INFER_RULES) {
		if (rule.kws.some((kw) => lower.includes(kw))) {
			return rule.dim;
		}
	}
	return "recon";
}

/**
 * Checks whether an (asset_id, dimension) pair has already accumulated >= 2
 * zero-yield completed/exhausted intents in this task.
 */
export function checkDimensionZeroYield(
	store: TenguStore,
	taskId: number,
	assetIds: number[],
	dimension: AttackDimension,
): { blocked: boolean; assetId?: number; zeroYieldCount: number } {
	if (assetIds.length === 0) return { blocked: false, zeroYieldCount: 0 };
	const doneIntents = store
		.listExplorationNodes({ taskId, kind: "intent", limit: 200 })
		.nodes.filter((n) => n.state === "exhausted" || n.state === "done");
	const edges = store.listExplorationEdges(taskId);
	const yieldCounts = new Map<number, number>();
	for (const e of edges) {
		if (e.relation === "yields") {
			yieldCounts.set(e.fromNodeId, (yieldCounts.get(e.fromNodeId) ?? 0) + 1);
		}
	}

	for (const aid of assetIds) {
		let zeroCount = 0;
		for (const intent of doneIntents) {
			if (!intent.assetIds.includes(aid)) continue;
			const payloadDim = normalizeDimension(String((intent.payload as Record<string, unknown>)?.dimension ?? ""));
			const intentDim = payloadDim || inferDimension(intent.summary);
			if (intentDim !== dimension) continue;
			if ((yieldCounts.get(intent.id) ?? 0) === 0) {
				zeroCount++;
			}
		}
		if (zeroCount >= 2) {
			return { blocked: true, assetId: aid, zeroYieldCount: zeroCount };
		}
	}
	return { blocked: false, zeroYieldCount: 0 };
}
