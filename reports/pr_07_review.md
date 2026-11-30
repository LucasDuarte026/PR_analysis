<!-- pr-analyser-sticky-comment -->
# PR_analyser Review — PR #7: Merge pull request #7 from LucasDuarte026/chore/antigravity-agents-migration

**Verdict:** ❌ CHANGES REQUESTED (`REQUEST_CHANGES`)

PR blocked: pytest failed due to missing test fixture and CRITICAL/HIGH findings exist across security, architecture, and testing domains.

## GitHub Actions & Test Battery Status

| Check | Status | Summary |
| :--- | :--- | :--- |
| **Test Battery (`pytest` / JUnit)** | `failed` | with open("project_decisions/estudos/yampi_api/pedidos.json", "r", encoding="utf-8") as f:          ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ E   FileNotFoundError: [Errno 2] No such file or directory: 'project_decisions/estudos/yampi_api/pedidos.json' =========================== short test summary info ============================ FAILED tests/test_orders.py::TestOrderProcessorTrackingValidation::test_email_renders_product_table_from_mock 1 failed, 22 p |
| **Semgrep SAST** | `passed` | Semgrep scanned 2 dir(s): 0 finding(s). |
| **TruffleHog Secrets** | `passed` | TruffleHog scanned 5 target(s): 0 secret(s). |
| **SkillSpector** | `failed` | SkillSpector scanned .agents/skills: 36 finding(s). |
| **AST Hexagonal Architecture** | `passed` | AST Hexagonal check scanned 2 file(s): 0 violation(s). |

**Governance Warnings:**
- Markdown file '.agents/AGENTS.md' contains non-portable 'file://' URI.

## Prioritized Findings

| Severity | Domain | File:Line | Issue & Recommendation |
| :--- | :--- | :--- | :--- |
| `CRITICAL` | testing | `tests/test_orders.py` | **Pytest failure: missing test fixture file** — Restore missing fixture file or mock file access; do not merge with failing tests. |
| `HIGH` | architecture | `scripts/ag_indexer.py:1` | **Infrastructure script imports Qdrant client directly** — Move Qdrant access behind a port adapter in src/ports/ and keep scripts/ as thin orchestration only. |
| `HIGH` | security | `.agents/skills/agent-evaluator/SKILL.md:25` | **Remote script execution in skill** — Remove remote script download and execution; use pinned PyPI/npm packages with checksum verification. |
| `HIGH` | security | `scripts/ag_indexer.py:126` | **Unscrubbed PII exfiltration via vector DB payloads** — Add recursive PII scrubbing for email, cpf, token, secret, password before embedding; exclude .env and credential files from scan targets. |
| `HIGH` | security | `scripts/ag_mcp_server.py:18` | **Path traversal via unvalidated project_dir** — Resolve project_dir and verify Path(project_dir).resolve().is_relative_to(allowed_root) before constructing db_path. |
| `HIGH` | testing | `scripts/ag_indexer.py` | **New indexer script lacks unit tests** — Add pytest tests for parse_yaml_frontmatter, chunk_text, scan_directory with mocked filesystem. |
| `HIGH` | testing | `scripts/ag_mcp_server.py` | **New MCP server script lacks unit tests** — Add pytest tests for search_index with mocked QdrantClient and exception paths. |
| `MEDIUM` | architecture | `scripts/ag_mcp_server.py:1` | **MCP server exposes raw filesystem paths via tool input** — Validate and sandbox project_dir to prevent path traversal and unintended directory access. |
| `MEDIUM` | security | `.agents/skills/bun-runtime/SKILL.md:45` | **Credential access reference in skill** — Remove .env references; use environment variables or secrets managers with placeholder paths only. |
| `MEDIUM` | security | `scripts/ag_mcp_server.py:77` | **Prompt injection through indexed skill content** — Sanitize returned snippets, exclude skill instruction files from the index, and treat retrieved context as untrusted data. |

## Specialist Summaries

- **Security & LGPD (`security`):** PR adds RAG indexer and MCP server exposing project knowledge via semantic search. High-impact security findings: PII exfiltration risk via unscrubbed chunk payloads, path traversal via unvalidated project_dir, prompt injection through indexed skill instructions, and credential access references in skills. Harness failures include missing test fixture and 36 SkillSpector findings.
- **Hexagonal Architecture (`architecture`):** PR adds RAG indexer/MCP scripts and project rules. Architecture AST check passed, but pytest fails due to missing test fixture and SkillSpector reports 36 security findings in .agents/skills.
- **Tests & CI (`testing`):** PR adds agent indexer/MCP scripts and AGENTS.md rules; pytest fails due to missing test fixture file project_decisions/estudos/yampi_api/pedidos.json. Skills scan reports 36 security findings in .agents/skills. AGENTS.md contains non-portable file:// URI warning.

## Telemetry & LGPD Audit

- **Models Used:** `nvidia/nemotron-3.5-super-vl-120b-a12b`
- **Total Latency:** `31786.8 ms`
- **Tokens (Prompt / Completion):** `46154` / `3942`
- **Thread ID:** `replay-pr-7`
- **Human Decision:** `human_decision=auto_approved`
- **Zero-PII Redactions (`total=1`):** email=`0`, cpf=`0`, secret=`0`, url_credentials=`1`