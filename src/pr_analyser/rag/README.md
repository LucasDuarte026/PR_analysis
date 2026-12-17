# `rag` Module (2-Layer Hybrid RAG Engine)

## Objective
Provide domain-filtered engineering standards retrieval (`RulesVectorIndex`) alongside temporal-safe, path-confined snapshot code inspection (`SnapshotCodeSearch`).

## Files & Responsibilities
- **`__init__.py`**: Exports `RuleChunk`, `RulesVectorIndex`, `CodeSearchHit`, `FileAstSummary`, and `SnapshotCodeSearch`.
- **`rules_index.py`**: Chunks Markdown documents by headings (`#`, `##`, `###`), parses `<!-- scope: <name> -->` section tags (defaulting to `global`), infers domains (`security`, `architecture`, `testing`), computes L2-normalized TF-IDF (`1-2` ngrams) embeddings, persists JSON vocabulary/IDF + float32 vectors + `scope` in SQLite (zero `pickle`, auto-migrating legacy `chunks` tables via `_ensure_scope_column()`), and retrieves Top-K chunks filtered by `scope` (`global` + target scope, or unfiltered when `scope=None`/`"*"`), `min_score`, and `max_chars`.
- **`snapshot_search.py`**: Enforces `_resolve_safe` (`is_relative_to(worktree_path)`) to block path traversal, reads line ranges safely, runs lexical regex/keyword searches excluding bulk/cache directories, and parses Python AST imports/classes/functions (`SyntaxError`-safe) consumed with domain-prioritized file ordering in `specialist_worker` (`tests/` first for `testing`, security-sensitive paths first for `security`, `src/` first for `architecture`).

## Strict Auto-Documentation Directive
Whenever chunking rules, vector storage schema, or path-confinement filters change, update this `README.md` and [../../../docs/architecture.md](../../../docs/architecture.md).

## Dependencies
- `rules_index.py` uses `sqlite3`, `numpy`, and `scikit-learn` (`TfidfVectorizer`).
- `snapshot_search.py` uses Python standard library (`ast`, `pathlib`, `re`).

## Future Enhancements
- Optional hybrid dense-embedding backend when running with local/API embedding models.
