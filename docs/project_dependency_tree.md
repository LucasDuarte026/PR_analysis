# Project Dependency Tree & Layer Rules — PR_analyser

This document defines the dependency topology of `PR_analyser`, enforcing clean separation between pure Pydantic contracts, deterministic security/harness adapters, hybrid RAG retrieval, cascading LLM transport, LangGraph state orchestration, and CLI/CI entrypoints.

## 1. Dependency Injection & Layer Diagram

```mermaid
flowchart TD
    subgraph CONTRACTS["1. Contracts & Schemas (Pure Data)"]
        SCH["src/pr_analyser/schemas.py"]
        STATE["src/pr_analyser/graph/state.py"]
    end

    subgraph ADAPTERS["2. Security, Harness, RAG & LLM Adapters"]
        SEC["src/pr_analyser/security/pii_redactor.py"]
        GIT["src/pr_analyser/git_loader/time_travel.py"]
        HAR["src/pr_analyser/harness/runner.py"]
        RAG_V["src/pr_analyser/rag/rules_index.py"]
        RAG_S["src/pr_analyser/rag/snapshot_search.py"]
        LLM["src/pr_analyser/llm/client.py"]
        PUB_M["src/pr_analyser/publishers/markdown_comment.py"]
        PUB_G["src/pr_analyser/publishers/github_poster.py"]
    end

    subgraph ORCHESTRATOR["3. LangGraph StateGraph Orchestration"]
        PRM["src/pr_analyser/graph/prompts.py"]
        NOD["src/pr_analyser/graph/nodes.py"]
        WRK["src/pr_analyser/graph/workflow.py"]
    end

    subgraph ENTRYPOINTS["4. Entrypoints & CI/CD"]
        CLI["src/pr_analyser/cli.py"]
        CI[".github/workflows/pr_analyser.yml"]
    end

    SEC --> SCH
    GIT --> SCH
    HAR --> SCH
    HAR --> SEC
    LLM --> SCH
    LLM --> SEC
    PUB_M --> SEC
    PUB_G --> SEC

    NOD --> SCH
    NOD --> STATE
    NOD --> PRM
    NOD --> SEC
    NOD --> HAR
    NOD --> RAG_V
    NOD --> RAG_S
    NOD --> LLM
    NOD --> PUB_M
    WRK --> STATE
    WRK --> NOD

    CLI --> GIT
    CLI --> HAR
    CLI --> RAG_V
    CLI --> LLM
    CLI --> WRK
    CLI --> PUB_G
    CI --> CLI
```

## 2. Invariant Layer Rules

1. **`schemas.py` & `graph/state.py` Have Zero Outbound Runtime Dependencies:**
   - `schemas.py` depends only on `pydantic` and Python standard library types; it never performs file I/O, Git calls, or HTTP requests.
2. **Trust Boundaries Are Enforced Inside Dedicated Adapters:**
   - `security/pii_redactor.py` is invoked unconditionally by `llm/client.py` (outbound LLM boundary), `harness/runner.py` (TruffleHog/Semgrep evidence boundary), and `publishers/markdown_comment.py` (output PR comment boundary).
   - `git_loader/time_travel.py` isolates all target-repo inspection in detached `/tmp/` worktrees with `finally` cleanup.
   - `rag/snapshot_search.py` confines all filesystem reads and AST parsing strictly under `worktree_path.resolve()`.
3. **Orchestrator (`graph/`) Depends on Protocols, Not Concrete HTTP Transports:**
   - `build_pr_analyser_graph` accepts `LLMProtocol`, enabling seamless swapping between `CascadingLLMClient` (local LiteLLM Gateway / CI OpenAI) and `DeterministicHeuristicLLMClient` (offline/tests).
4. **No Circular Imports:**
   - Dependencies flow strictly inward/downward from `cli.py` -> `graph/` -> adapters -> `schemas.py`.
