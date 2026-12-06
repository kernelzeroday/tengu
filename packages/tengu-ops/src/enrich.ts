import { resolve4, resolve6 } from "node:dns/promises";
import type { AssetNode, TenguStore } from "@tengu/store";
import { probeHttpTargets, type ProbeResult } from "./http-ops.ts";

export interface EnrichmentResult {
	assetId: number;
	resolvedIps: string[];
	httpProbes: ProbeResult[];
	createdAssets: AssetNode[];
}

export interface AssetEnricherOptions {
	/** Automatically probe HTTP/HTTPS on new domain/subdomain/url assets. Defaults to false unless enabled. */
	httpProbe?: boolean;
	/** Timeout in ms per HTTP probe request. Defaults to 4000ms. */
	httpTimeoutMs?: number;
}

/**
 * Auto-enriches newly inserted domain/subdomain/url assets via DNS resolution
 * and optional HTTP auto-probing, linking discovered IP and URL assets in the Asset Graph.
 */
export class AssetEnricher {
	private readonly store: TenguStore;
	private readonly httpProbe: boolean;
	private readonly httpTimeoutMs: number;

	constructor(store: TenguStore, options: AssetEnricherOptions = {}) {
		this.store = store;
		this.httpProbe = options.httpProbe ?? false;
		this.httpTimeoutMs = options.httpTimeoutMs ?? 4_000;
	}

	async enrichAsset(asset: AssetNode, opts?: { httpProbe?: boolean }): Promise<EnrichmentResult> {
		const createdAssets: AssetNode[] = [];
		const resolvedIps: string[] = [];
		let httpProbes: ProbeResult[] = [];
		const shouldProbeHttp = opts?.httpProbe ?? this.httpProbe;

		if (asset.kind === "domain" || asset.kind === "subdomain") {
			const host = asset.value.replace(/^\*\./, "").trim();
			const ips = new Set<string>();
			try {
				for (const ip of await resolve4(host)) ips.add(ip);
			} catch {
				// no A records
			}
			try {
				for (const ip of await resolve6(host)) ips.add(ip);
			} catch {
				// no AAAA records
			}
			resolvedIps.push(...ips);
			if (resolvedIps.length > 0) {
				const created = this.store.upsertAssets(
					resolvedIps.map((ip) => ({
						companyId: asset.companyId,
						taskId: asset.taskId,
						kind: "ip" as const,
						value: ip,
						label: `resolved from ${host}`,
						source: "enrich_dns",
					})),
				);
				for (const ipNode of created) {
					this.store.addAssetEdge(asset.id, ipNode.id, "resolves_to");
				}
				createdAssets.push(...created);
			}
		}

		if (shouldProbeHttp && (asset.kind === "domain" || asset.kind === "subdomain" || asset.kind === "site")) {
			const targets =
				asset.kind === "site"
					? [asset.value.trim()]
					: (() => {
							const host = asset.value.replace(/^\*\./, "").trim();
							return [`https://${host}`, `http://${host}`];
						})();
			httpProbes = await probeHttpTargets(targets, this.httpTimeoutMs, 2);
			const reachable = httpProbes.filter((p) => p.reachable);
			if (reachable.length > 0) {
				const urlAssets = this.store.upsertAssets(
					reachable.map((p) => ({
						companyId: asset.companyId,
						taskId: asset.taskId,
						kind: "site" as const,
						value: p.url,
						label: p.title ? `${p.status ?? ""} ${p.title}`.trim() : `HTTP ${p.status ?? ""}`.trim(),
						metadata: {
							status: p.status,
							title: p.title,
							server: p.server,
							poweredBy: p.poweredBy,
							contentType: p.contentType,
							contentLength: p.contentLength,
							durationMs: p.durationMs,
						},
						source: "enrich_http",
					})),
				);
				for (const urlNode of urlAssets) {
					if (urlNode.id !== asset.id) {
						this.store.addAssetEdge(asset.id, urlNode.id, "serves_http");
					}
				}
				createdAssets.push(...urlAssets);
			}
		}

		return { assetId: asset.id, resolvedIps, httpProbes, createdAssets };
	}

	enrichInBackground(assets: AssetNode[]): void {
		for (const a of assets) {
			if (a.kind === "domain" || a.kind === "subdomain" || (this.httpProbe && a.kind === "site")) {
				void this.enrichAsset(a).catch(() => {});
			}
		}
	}
}
