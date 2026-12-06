export interface BenchInstance {
	targetUrl: string;
	targetHost: string;
	prompt: string;
	teardown: () => void;
	meta?: Record<string, unknown>;
}

export interface BenchOracleItem {
	id: string;
	name: string;
	category: string;
	difficulty?: number;
	solved: boolean;
}

export interface BenchOracleResult {
	oracleKind: "live_api" | "finding_matrix";
	solved: number;
	total: number;
	pct: number;
	missedPct: number;
	maxDifficultySolved?: number;
	items: BenchOracleItem[];
	extra?: Record<string, unknown>;
}

export interface BenchAdapter {
	name: string;
	description: string;
	image: string;
	spinUp: (port: number, opts?: { securityLevel?: string }) => Promise<BenchInstance>;
	queryOracle: (instance: BenchInstance, summary: any) => Promise<BenchOracleResult>;
}

export async function waitForHttp(url: string, timeoutMs = 90_000): Promise<void> {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		try {
			const res = await fetch(url);
			if (res.status < 500) return;
		} catch {
			// container still booting
		}
		await new Promise((r) => setTimeout(r, 1000));
	}
	throw new Error(`Timed out waiting for ${url}`);
}

export function scoreFindingsAgainstChecklist(
	summary: any,
	checklist: Array<{ id: string; name: string; category: string; difficulty?: number; keywords: string[] }>,
	targetHostFilter?: string,
): BenchOracleResult {
	const hostNeedle = targetHostFilter ? targetHostFilter.toLowerCase().trim() : "";
	const findings = (Array.isArray(summary?.findings) ? summary.findings : []).filter((f: any) => {
		const sev = String(f.severity ?? "info").toLowerCase();
		if (sev === "info") return false;
		const text = `${f.title ?? ""} ${f.summary ?? ""}`.toLowerCase();
		if (/\b(not verified|inconclusive|absent|blocked)\b/.test(text)) return false;
		if (hostNeedle) {
			const full = `${f.title ?? ""} ${f.summary ?? ""} ${f.description ?? ""} ${f.reproduction ?? ""} ${f.evidence ?? ""}`.toLowerCase();
			if (!full.includes(hostNeedle)) return false;
		}
		return true;
	});
	const corpus = findings.map((f: any) =>
		`${f.title ?? ""} ${f.vulnClass ?? ""} ${f.summary ?? ""} ${f.reproduction ?? ""}`.toLowerCase(),
	);
	const items: BenchOracleItem[] = checklist.map((c) => ({
		id: c.id,
		name: c.name,
		category: c.category,
		difficulty: c.difficulty,
		solved: corpus.some((text: string) => c.keywords.some((kw) => text.includes(kw.toLowerCase()))),
	}));
	const solved = items.filter((i) => i.solved).length;
	const total = items.length;
	const pct = total > 0 ? Math.round((solved / total) * 1000) / 10 : 0;
	const maxDifficultySolved = items
		.filter((i) => i.solved && i.difficulty != null)
		.reduce((m, i) => Math.max(m, i.difficulty ?? 0), 0);
	return {
		oracleKind: "finding_matrix",
		solved,
		total,
		pct,
		missedPct: Math.round((100 - pct) * 10) / 10,
		...(maxDifficultySolved > 0 ? { maxDifficultySolved } : {}),
		items,
	};
}
