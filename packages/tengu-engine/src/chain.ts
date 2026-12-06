import type { Severity, TenguStore } from "@tengu/store";
import { type AttackDimension, inferDimension, normalizeDimension } from "./dimension.ts";

/**
 * 1:1 TypeScript port of ARTEX/Pojun `agent/chain.go`.
 * Deterministically spawns a chained follow-up intent after a HIGH/CRITICAL finding
 * is recorded, pushing from "vulnerability exists" to "full verified impact".
 */
export function chainNext(dim: AttackDimension): { nextDimension: AttackDimension; goal: string } | null {
	switch (dim) {
		case "injection":
			return {
				nextDimension: "data-export",
				goal: "Exploit the confirmed injection point (read-only) to extract database schema, user accounts, credentials/hashes, or admin access, proving full CRITICAL impact with concrete HTTP evidence.",
			};
		case "upload":
		case "rce":
			return {
				nextDimension: "cred-reuse",
				goal: "Use the confirmed upload/RCE capability (non-destructively) to verify execution context (`id`/`whoami`), read accessible config/credentials, and determine privilege level.",
			};
		case "authz":
			return {
				nextDimension: "data-export",
				goal: "Leverage the confirmed broken authorization / IDOR to read sibling endpoints, enumerate other users' sensitive records (tokens/PII), and test whether state/role/price modification is possible on self-created test objects.",
			};
		case "ssrf":
			return {
				nextDimension: "recon",
				goal: "Use the confirmed SSRF to probe reachable internal services or metadata endpoints (read-only) and identify next-hop targets.",
			};
		case "cred-reuse":
			return {
				nextDimension: "privesc",
				goal: "Use the confirmed credentials, password hashes, or tokens to authenticate as higher-privileged/admin principals and verify what administrative endpoints and data become accessible.",
			};
		case "payment":
			return {
				nextDimension: "data-export",
				goal: "Verify end-to-end business impact of the payment/order/wallet logic flaw using self-created test objects (record before/after state) and capture concrete HTTP proof.",
			};
		case "privesc":
			return {
				nextDimension: "data-export",
				goal: "With the elevated privilege, confirm access to admin-only endpoints and sensitive data (read-only) to document maximum verified impact.",
			};
		default:
			return null;
	}
}

export interface ChainDispatchResult {
	chainIntentId: number | null;
	nextDimension?: AttackDimension;
	note?: string;
}

export function dispatchChainIntent(
	store: TenguStore,
	input: {
		taskId: number;
		vulnClass: string;
		title: string;
		summary: string;
		severity: Severity;
		assetIds: number[];
		findingId: number;
		findingNodeId: number;
		intentId?: number | null;
	},
): ChainDispatchResult {
	if (input.severity !== "critical" && input.severity !== "high") {
		return { chainIntentId: null };
	}

	const dim = normalizeDimension(input.vulnClass) || inferDimension(`${input.vulnClass} ${input.title} ${input.summary}`);
	const next = chainNext(dim);
	if (!next) return { chainIntentId: null };

	// Guard: do not spawn duplicate chain intents for the same finding or if an open/running chain already exists
	const existingIntents = store.listExplorationNodes({ taskId: input.taskId, kind: "intent", limit: 150 }).nodes;
	const alreadyChained = existingIntents.some((n) => {
		const p = (n.payload ?? {}) as Record<string, unknown>;
		if (Number(p.chained_from_finding_id) === input.findingId) return true;
		if (
			(n.state === "open" || n.state === "running") &&
			p.dimension === next.nextDimension &&
			input.assetIds.length > 0 &&
			input.assetIds.some((aid) => n.assetIds.includes(aid))
		) {
			return true;
		}
		return false;
	});
	if (alreadyChained) {
		return { chainIntentId: null, note: `Chain intent already active for finding #${input.findingId}` };
	}

	const summary = `[Auto-Chain from Finding #${input.findingId}: ${input.title}] ${next.goal}`;
	const node = store.addExplorationNode({
		taskId: input.taskId,
		kind: "intent",
		state: "open",
		summary,
		assetIds: input.assetIds,
		payload: {
			summary,
			asset_ids: input.assetIds,
			priority: input.severity === "critical" ? 9 : 8,
			dimension: next.nextDimension,
			chained_from_finding_id: input.findingId,
			hypothesis: `Confirmed Finding #${input.findingId} (${input.title}) can be escalated via ${next.nextDimension} to prove deeper impact.`,
			success_criteria: `Concrete HTTP/data proof of escalated impact (L3/L4) recorded via report_finding or record_fact.`,
		},
	});
	store.addExplorationEdge(input.taskId, input.findingNodeId, node.id, "derives");
	if (input.intentId) {
		store.addExplorationEdge(input.taskId, input.intentId, node.id, "derives");
	}
	return {
		chainIntentId: node.id,
		nextDimension: next.nextDimension,
		note: `Auto-dispatched chained ${next.nextDimension} intent #${node.id} from Finding #${input.findingId}`,
	};
}
