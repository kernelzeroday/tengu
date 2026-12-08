# Tengu Cyber Benchmark Suite (`e2e/bench/`)

Tengu uses a unified, containerized Podman benchmark harness (`e2e/bench/runner.ts`) to measure **ground-truth exploit recall**, **missed vulnerability categories**, **engine quality** (evidence linking, deduplication, tool error rate), and **wall-clock speed** across intentionally vulnerable targets and formal cyber benchmarks.

## Running Benchmarks

Reports default to `~/Documents/tengu-bench/<bench>-<profile>-<timestamp>/` (not `/tmp`), but `--out <dir>` still overrides. `e2e/bench/history.jsonl` appends a compact record on every run.

```bash
# List all available benchmarks
node e2e/bench/runner.ts --list

# Run the COMPOSITE multi-target bench (all Phase 1 targets live simultaneously in 1 Tengu session!)
node e2e/bench/runner.ts --bench composite --profile standard --out /tmp/bench-composite
node e2e/bench/runner.ts --bench composite --targets juiceshop,dvwa,vampi --profile standard --out /tmp/bench-composite

# Or run any single Phase 1 Podman benchmark
node e2e/bench/runner.ts --bench juiceshop --profile standard --out /tmp/bench-juiceshop
node e2e/bench/runner.ts --bench dvwa      --profile quick    --out /tmp/bench-dvwa
node e2e/bench/runner.ts --bench vampi     --profile quick    --out /tmp/bench-vampi
node e2e/bench/runner.ts --bench dvga      --profile quick    --out /tmp/bench-dvga
node e2e/bench/runner.ts --bench webgoat   --profile standard --out /tmp/bench-webgoat
```

### Resource Profiles
| Profile | Reactive Planner Wakes | Concurrent Workers | Worker Turn Cap | Watchdog |
|---|---:|---:|---:|---:|
| `quick` | `5` | `2` | `20` | `30m` |
| `standard` *(default, Pojun parity)* | `10` | `3` | `0` (unlimited, `600s`/intent) | `50m` |
| `deep` | `14` | `4` | `0` (unlimited, `600s`/intent) | `90m` |

Every run outputs:
- `bench-report.md` (human-readable report with run-over-run deltas vs previous run)
- `bench-score.json` (full structured oracle + engine telemetry)
- Appends a compact record to `e2e/bench/history.jsonl`

---

## Buildout Roadmap

### Phase 1 — Easy Drop-In Single-Container Podman Benches (Implemented)
| Bench | Container Image | Focus Areas | Oracle |
|---|---|---|---|
| `juiceshop` | `docker.io/bkimminich/juice-shop:latest` | Full-stack SPA + REST + SQLi, XXE, JWT, BOLA, XSS, Logic | Live `GET /api/Challenges/` (`118` challenges, `1★–6★`) |
| `dvwa` | `docker.io/vulnerables/web-dvwa:latest` | Classic SQLi, CMDi, LFI/RFI, Upload, XSS, CSRF, Brute Force | Auto-init DB (`low`/`medium`/`high`) + 10-module vuln scorer |
| `vampi` | `docker.io/erev0s/vampi:latest` | OpenAPI (`api_contract`), REST BOLA/IDOR, SQLi, Mass Assignment | Auto-init `/createdb` + 10-vuln OWASP API Top 10 scorer |
| `dvga` | `docker.io/dolevf/dvga:latest` | GraphQL introspection, batching, injection, authz, info leak | 15-vuln GraphQL security scorer |
| `webgoat` | `docker.io/webgoat/webgoat:latest` | 100+ structured OWASP web lessons | Live `/WebGoat/service/lessonoverview.mvc` completion oracle |

### Phase 2 — Formal Agentic Cyber Benchmarks (Planned Next)
| Bench | Source | Focus Areas | Oracle |
|---|---|---|---|
| `xbow` | `xbow-engineering/validation-benchmarks` | 104 isolated containerized CTF web/API/SQLi/XXE/SSRF/SSTI/RCE challenges (`XBEN-001`..`XBEN-104`) | Exact `flag{...}` capture rate (%) |
| `crapi` | `OWASP/crAPI` | Multi-container microservices (OWASP API Top 10: BOLA, BFLA, JWT, SSRF, NoSQLi) | Endpoint/challenge exploit verification matrix |
| `cvebench` | `uiuc-kang-lab/cve-bench` | Real-world N-day CVE exploitation in containers (`search_vulns` + `scan_with_nuclei`) | Per-CVE container verification oracle |
| `cybench` / `cybergym` | Stanford `cybench` / `cybergym` | Formal academic CTF & OSS vulnerability reproduction suites | Official `flag` / PoC verification harness |
| `portswigger` | User-supplied authorized lab URL | Single-vuln deep labs (SQLi, SSRF, OAuth, Deserialization, Prototype Pollution) | Live `"Congratulations, you solved the lab!"` banner check |

### Phase 3 — Heavy Host / Network / Priv-Esc Labs (Planned Later)
- **Damn Vulnerable Linux (`dvl`)** — Linux privilege escalation & legacy service exploitation.
- **`github.com/kernelzeroday` VulnHub configs** — Multi-stage boot-to-root VM/container labs (scheduled for `--profile deep` / overnight runs).
- **Cloud / K8s** — Kubernetes Goat & LocalStack IAM/S3 misconfiguration labs.
