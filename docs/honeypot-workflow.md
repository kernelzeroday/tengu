# Honeypot Awareness Workflow — Design Plan

**Status:** Implemented. `packages/tengu-engine/src/honeypot.ts` (`HoneypotAssessmentManager`, `gatherHoneypotObservation`, `computeDeterministicScorecard`, `assessHoneypotObservation`, `propagateHoneypotAssessment`) is wired into the engine via the orchestrator's pre-flight/probe paths and the planner/worker prompt injection. Grounded in the current Tengu architecture (orchestrator loop, exploration graph, findings, AssetEnricher, prompt injection, intercept engine).

## 1. Problem statement

Worker agents currently fly blind into the assets they probe. A target may be a sophisticated honeypot (e.g. Chinese-hosted hosts accessed from an external network, which route via a dynamic-modular honeypot instead of real services), a static bait page, or an intentionally deceptive fixture. Findings get recorded, but nothing tells the Planner or the worker:

- That an asset is *likely a honeypot* (cosmetic traffic, static replies, weird ports).
- That an asset is *suspicious* (answers but doesn't coherently represent the declared network).
- How the **route** should be treated for this network (expect deception, prefer an alternative egress, avoid giving up prematurely or conclude too fast).

The user's ask: *a workflow that runs very early in tests to determine a suspiciousness/honeypot rating for the host and network being audited.* The resulting finding must be **made visible to other workers interacting with that host/network** and must inform **network blocks / routing guidance**.

Explicitly: **not** a brittle regex/ruleset, **not** hard-coded static guidance. **A workflow** — deterministic gathering + semantic interpretation + systemic propagation.

## 2. Known signal sources (per asset/network)

| # | Signal | Type | Source |
|---|--------|------|--------|
| 1 | Port breadth (almost every common port answers) | Deterministic | Active: `naabu` top-20/100 sweep |
| 2 | Service–port coherence (banner matches open service, TLS/HTTP sane) | Deterministic | Banner grab + `httpx`/`tlsx` probes |
| 3 | Static-reply pattern (identical body across distinct requests) | Deterministic | 2–3 request variants, byte-compare |
| 4 | IOC / bait keywords in replies (public honeypot signature strings) | Deterministic observation, LLM judgment | Fetch HTTP bodies, extract reply-keyword set |
| 5 | Port breadth + coherence via passively-reported Shodan data (ports/org/asn/country/titles) | Passive | Shodan CLI `host` (no target contact). NOTE: `shodan honeyscore` is DEPRECATED in this CLI version — it errors with "Honeyscore has been integrated into the regular crawlers". The meaningful honeypot-ish signal available is port breadth/count + org/asn/country + HTTP titles + incoherence, not a numeric score. |
| 6 | Known public honeypot software fingerprints (Cowrie, Dionaea, Kippo, Nepenthes, Honeypot-Tarpit, iHoneypot, G-Net, HoneyPy) | Data (list of fingerprint kinds, not regex) | LLM compare of observed product/banners/headers |
| 7 | Geo/topology heuristics (incoherence between declared network and replies, e.g. China-hosted + externally-routed access) | LLM-judged observation | Shodan org/asn + network context |
| 8 | General suspicion — coherence, rarity of response pattern, non-standard metadata | LLM-judged from the above | Semantic synthesis |

Not a truth table — a **scorecard with confidence**.

## 3. Where it lives in the flow

```
runTask start
   │  bootstrapInitialRecon (existing)
   ▼
╔══════════════════════════════╗  NEW: _preflightHoneypotAssessment(taskId)
║  Honeypot Preflight  (~30s   ║  ≤8 hosts, fail-open on error
║  wall-clock, one-shot)      ║  per-host, never blocks planner round 1
╚══════════════════════════════╝
   │  (record verdicts as facts + asset metadata; emit finding(s) for suspicious hosts)
   ▼
Planner round 1 (nudge: target-integrity findings + route_guidance)
   │
   ▼
Workers launch (prompt includes per-host honeypot block from store)
```

Plus a **lazy per-asset hook**: every `insert_assets` dispatches a bounded background task (≤15s) for an *uncontested* asset's preflight (hosts not in the already-assessed set). Fail-open: never block the planner, never stall workers.

And a **network-level rollup** (v2 or v3): one parent assessment per ASN/subnet.

## 4. Architecture components

### 4.1 `packages/tengu-ops/src/honeypot.ts` — deterministic gatherer

Pure, no LLM dependency. Returns a typed `HoneypotObservation`:

```ts
interface HoneypotObservation {
  host: string;
  ports: number[];
  portBreadth: { openCount: number; sampleSize: number; ratio: number };
  staticReply: { identicalBodies: number; totalVariants: number };
  serviceCoherence: string[];           // "port 80 returned HTTP-ish"...
  banners: Array<{ port: number; banner: string; productHint?: string }>;
  httpBodies: string[];                 // short truncations for keyword inspection
  shodan: { ports: number[]; org?: string; asn?: string; hostnames: string[]; openPorts: number; httpTitle?: string; os?: string };
  iocKeywords: string[];                // detected reply keywords
  fetchedAt: string;
}
```

- **Passive leg** (zero target contact): `shodan_lookup({ action: "host", target })` already exists. NOTE: do NOT add a `honeyscore` action — this Shodan CLI version deprecated it ("Honeyscore has been integrated into the regular crawlers").
- **Active leg** (bounded): `naabu` top-20 ports (or `--top-ports 20`), fetch root URL (4–5s), 2 GET/HEAD for the same resource (`/` and `/favicon.ico`), tlsx on TLS ports — all with short timeouts. No spidering, no fuzzing, no message-rate hammering.

### 4.2 `packages/tengu-engine/src/honeypot.ts` — assessment engine

```ts
interface HoneypotAssessment {
  host: string;
  score: number;                 // 0.0 (clear) → 1.0 (very suspicious)
  confidence: number;            // 0.0–1.0
  verdict: "clear" | "suspicious" | "likely-honeypot" | "unknown";
  evidence: string[];            // short, one-line, verifiable statements
  shodanHoneyScore: number | null;
  networkContext?: string;       // e.g. "China-hosted"
  routeGuidance?: string[];      // ["expect deceptive replies", "consider alternate egress"]
  suggestedActions: string[];    // ["collect additional verified evidence", "defer findings involving this host to in-network route"]
  source: "llm" | "deterministic-fallback";
}
```

**LLM pass** (new, cheap — uses the existing `LlmPool` endpoint, not a heavyweight model):
- Prompt: show all observations, demand a JSON verdict + evidence list + 3–4
  one-line route/behavior suggestions.
- Deterministic fallback: compute the scorecard from raw numbers (portBreadth ratio, staticReply ratio, service-coherence mismatches, shodan breadth/org) and produce the same shape. Never swallow failure — record `unknown` with the missing signal names.

**Propagation** (where the "alert workers" happens):
- Record a **fact** (kind: "fact") for every host, always — e.g. *"host 47.238.126.251: score 0.71 (suspicious), confidence 0.8 — static reply + 22/80/8080 open; shodan shows 14 open ports across diverse services"*. These facts ride into the graph overview (planner) and the worker prompt's recent-fact digest.
- Record a **finding** (vulnClass: "honeypot") when verdict is `suspicious` or `likely-honeypot`, severity: `info` by default (trust-boundary signal, not an exploit). Reuse the existing `report_finding` path/finding-curator so duplicate/evidence handling is consistent.
- Write the verdict into the **asset's metadata** (`assets.metadata.honeypotRisk`) — cheap, unlocking worker visibility on `list_assets` without prompt-bloat.
- Emit a **sibling steer** to running workers touching this host (same pattern as the finding_reported live-sync broadcast).
- Update the **planner nudges** (the existing nudges array) with a hard one-liner per affected host: *"Host 47.238.126.251 is suspected honeypot (0.71, 0.8 conf). Workers: prefer direct route, avoid deep auth replay, expect sparse replies."*
- Notifications: on medium+ or `likely-honeypot`, dispatch a finding_created-style operator notification (via the existing NotificationDispatcher).

### 4.3 Re-eval policy

- Cache per host per task: `assessedHosts[host] = verdict`. One assessment per asset discovery event.
- Re-assess only when: new asset discovery adds a same-network sibling, or per-engagement after significant change (e.g. a fact contradicting the verdict). **No auto re-loop.**
- **Fail-open**: if the assessment errors (network, Shodan, LLM), record `unknown` + reason, never silently proceed as if clear.

### 4.4 Worker-facing routing guidance — the "network block"

The Chinese-hosted-via-external-route example is the motivating case. Routing is not an intercept-rule concept — it is a **behavioral guideline** for workers' tool calls:

- The engine does **not** hard-deny or intercept outbound traffic based on suspicion (that's the intercept engine's job — rules are operator-set). Preflight is advisory.
- But the prompt block + nudge tells the worker: *"this host is likely a dynamic honeypot routed through an external gateway — do not treat identical replies as genuine service responses; use the same-route comparison or probe in-country to confirm."*
- If the task has multiple proxies/sinks available (e.g. `listener_start`, internal proxy), the planner could *route requests on that host through it* — that's a **worker directive**, not an intercept rule.

Optional v3 addition: network-level rollup — one parent finding per ASN ("AS45102: 2/5 sampled hosts flagged suspicion"), which would be the closest to a real "network block" signal. Keep in v2/v3, not v1.

## 5. Integration points (concrete)

| Location | Change |
|---|---|
| `packages/tengu-ops/src/honeypot.ts` | NEW — deterministic gatherer + observation type |
| `packages/tengu-engine/src/honeypot.ts` | NEW — assessment engine + propagation (facts/finding/metadata/notifications) |
| `packages/tengu-engine/src/orchestrator.ts` | Call `runHoneypotPreflight(taskId)` after `bootstrapInitialRecon`; hook lazy re-assessment for new assets (in `insert_assets` flow) |
| `packages/tengu-engine/src/tools.ts` (`shodan_lookup`) | No change needed — `host` action already gathers breadth/org data; no `honeyscore` action |
| `packages/tengu-engine/src/prompts.ts` | Add per-host honeypot block to `buildPlannerPrompt` / `buildWorkerPrompt` (next to `HOST_TOPOLOGY_FACT`) |
| `packages/tengu-cli/src/cli.ts` | Optional `tengu task <id> honeypot <asset>` — manual re-eval (nice-to-have) |
| Tests | NEW — scorecard fallback, verdict propagation, fail-open on missing shodan, LLM-fallback contract (no live targets required) |

**Non-integration v1 scope decision**: don't make any intercept rule, don't add a new tool to workers, don't make the `tengu task` run slower than ~35s of pre-planner latency. Workers and planner see one packed prompt block and at most one finding per host — nothing noisy.

## 6. Why workflow, not rules

- Rules drift (new honeypot software appears); a workflow over *observations* absorbs them.
- The LLM reads the observation set (including Shodan org/asn and reply keywords) and infers **why** a host is suspicious — a static regex can't.
- Observations stay structured, so the heuristic scorecard doubles as an honest fallback (no brittle regexp).
- The finding/fact/metadata chain is what "makes it aware to other workers" — propagating via the graph, not via a side file that only the operator sees.

## 7. Open questions for the operator (decisions)

1. Should this be a **hard pre-flight gate** (block planner round 1 until assessed) or a **fail-open async** (planner starts, workers steered as verdicts land)? Plan: fail-open, bounded.
2. Finding severity policy: `info` default; bump to `medium` on strong static-reply + port breadth (Shodan honeyscore is deprecated in this CLI — use breadth/org/coherence as the deterministic proxy). Alternatives?
3. New `vuln_class`: `"honeypot"` (lowercase, matches existing style: "xss", "sqli"). Acceptable?
4. Should the finding *number* also appear in the worker-prompt nudge per-host, or keep it in the facts digest? Plan: both (nudge for routing-critical hosts, facts for the rest).
5. Opt-out flag? E.g. `tengu task start --no-preflight` or a task-level `honeypot_preflight: false`. Plan: on by default for tasks with ≤ 20 hosts; documented opt-out.
6. When Ash-level "network block" (network-level rollup) should land — v1 per-host only, or v2 with subnet rollup?

## 8. Design invariants

- Deterministic gathering, LLM-judged decision, fact-first propagation, fail-open everywhere.
- Never mute the finding pipeline — verdicts are recorded even on error (`unknown`).
- No hard-coded ASN/geo logic in prompts — topology belongs in the facts, geo verdicts in prompts.
- Re-use `report_finding`, `record_fact`, `insert_assets`, `add_task_scope`, `set_constraints` — don't introduce new plumbing.
