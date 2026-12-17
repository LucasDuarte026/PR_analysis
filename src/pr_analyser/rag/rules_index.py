"""SQLite-backed TF-IDF cosine vector index over Markdown engineering standards."""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import numpy as np
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer

_Domain = Literal["security", "architecture", "testing"]
_HEADING_RE = re.compile(r"^(#{1,3})\s+(.+?)\s*$")
_SCOPE_COMMENT_RE = re.compile(r"<!--\s*scope:\s*([a-zA-Z0-9_-]+)\s*-->")


@dataclass
class RuleChunk:
    """A single heading-delimited engineering rule chunk stored in SQLite."""

    chunk_id: str
    source_file: str
    domain: _Domain
    heading: str
    content: str
    scope: str = "global"


def _infer_domain(md_path: Path, domain_map: dict[str, str] | None) -> _Domain:
    if domain_map:
        mapped = domain_map.get(md_path.name) or domain_map.get(md_path.stem)
        if mapped in ("security", "architecture", "testing"):
            return mapped  # type: ignore[return-value]

    lower = md_path.stem.lower()
    if any(tok in lower for tok in ("security", "lgpd")):
        return "security"
    if any(tok in lower for tok in ("arch", "hexagonal", "postgres")):
        return "architecture"
    if any(tok in lower for tok in ("test", "ci", "deliverability")):
        return "testing"
    return "architecture"


def _split_markdown_by_headings(md_path: Path, domain: _Domain) -> list[RuleChunk]:
    text = md_path.read_text(encoding="utf-8", errors="replace")
    chunks: list[RuleChunk] = []
    current_heading = md_path.stem
    current_scope = "global"
    buffer: list[str] = []
    counter = 0

    def flush() -> None:
        nonlocal counter
        body = "\n".join(buffer).strip()
        if not body:
            return
        chunks.append(
            RuleChunk(
                chunk_id=f"{md_path.stem}::{counter}",
                source_file=md_path.name,
                domain=domain,
                heading=current_heading,
                content=body,
                scope=current_scope,
            )
        )
        counter += 1

    for line in text.splitlines():
        match = _HEADING_RE.match(line)
        if match:
            flush()
            buffer.clear()
            current_heading = match.group(2).strip()
            current_scope = "global"
        else:
            scope_match = _SCOPE_COMMENT_RE.search(line)
            if scope_match:
                current_scope = scope_match.group(1)
                cleaned = _SCOPE_COMMENT_RE.sub("", line).strip()
                if cleaned:
                    buffer.append(cleaned)
            else:
                buffer.append(line)

    flush()
    return chunks


class RulesVectorIndex:
    """Persistent SQLite TF-IDF (1-2 ngram, L2-normalized) vector store for rules."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _ensure_schema(conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS chunks (
                chunk_id TEXT PRIMARY KEY,
                source_file TEXT NOT NULL,
                domain TEXT NOT NULL,
                scope TEXT NOT NULL DEFAULT 'global',
                heading TEXT NOT NULL,
                content TEXT NOT NULL,
                vector BLOB NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vectorizer_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )

    @staticmethod
    def _ensure_scope_column(conn: sqlite3.Connection) -> None:
        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(chunks)").fetchall()
        }
        if columns and "scope" not in columns:
            try:
                conn.execute(
                    "ALTER TABLE chunks ADD COLUMN scope TEXT NOT NULL DEFAULT 'global'"
                )
            except sqlite3.OperationalError as exc:
                if "duplicate column name" not in str(exc).lower():
                    raise

    def build_from_directory(
        self,
        kb_dir: Path,
        domain_map: dict[str, str] | None = None,
    ) -> int:
        """Chunk Markdown files in ``kb_dir``, fit TF-IDF, and persist to SQLite."""
        kb_path = Path(kb_dir)
        chunks: list[RuleChunk] = []
        for md_file in sorted(kb_path.glob("*.md")):
            domain = _infer_domain(md_file, domain_map)
            chunks.extend(_split_markdown_by_headings(md_file, domain))

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            self._ensure_schema(conn)
            self._ensure_scope_column(conn)
            conn.execute("DELETE FROM chunks")
            conn.execute("DELETE FROM vectorizer_meta")

            if not chunks:
                conn.commit()
                return 0

            corpus = [f"{chunk.heading}\n{chunk.content}" for chunk in chunks]
            vectorizer = TfidfVectorizer(
                ngram_range=(1, 2),
                sublinear_tf=True,
                norm="l2",
            )
            matrix = vectorizer.fit_transform(corpus).astype(np.float32).toarray()

            vocab_serializable = {
                str(term): int(idx) for term, idx in vectorizer.vocabulary_.items()
            }
            idf_serializable = [float(val) for val in vectorizer.idf_]

            conn.executemany(
                """
                INSERT INTO chunks (
                    chunk_id, source_file, domain, scope, heading, content, vector
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        chunk.chunk_id,
                        chunk.source_file,
                        chunk.domain,
                        chunk.scope,
                        chunk.heading,
                        chunk.content,
                        matrix[idx].astype(np.float32).tobytes(),
                    )
                    for idx, chunk in enumerate(chunks)
                ],
            )
            conn.executemany(
                "INSERT INTO vectorizer_meta (key, value) VALUES (?, ?)",
                [
                    ("vocabulary_json", json.dumps(vocab_serializable)),
                    ("idf_json", json.dumps(idf_serializable)),
                    ("ngram_range", json.dumps([1, 2])),
                    ("sublinear_tf", json.dumps(True)),
                ],
            )
            conn.commit()

        return len(chunks)

    def query(
        self,
        query_text: str,
        domain: str | None = None,
        top_k: int = 4,
        *,
        scope: str | None = None,
        min_score: float = 0.0,
        max_chars: int | None = None,
    ) -> list[RuleChunk]:
        """Return Top-K rule chunks ordered by cosine similarity descending."""
        if top_k <= 0 or not query_text.strip() or not self.db_path.is_file():
            return []

        with self._connect() as conn:
            meta_rows = conn.execute("SELECT key, value FROM vectorizer_meta").fetchall()
            meta = {row["key"]: row["value"] for row in meta_rows}
            if "vocabulary_json" not in meta or "idf_json" not in meta:
                return []

            self._ensure_scope_column(conn)
            vocab: dict[str, int] = json.loads(meta["vocabulary_json"])
            idf = np.asarray(json.loads(meta["idf_json"]), dtype=np.float32)
            ngram_raw = json.loads(meta.get("ngram_range", "[1, 2]"))
            ngram_range = (int(ngram_raw[0]), int(ngram_raw[1]))
            sublinear_tf = bool(json.loads(meta.get("sublinear_tf", "true")))

            clauses: list[str] = []
            params: list[Any] = []
            if domain is not None:
                clauses.append("domain = ?")
                params.append(domain)
            if scope is not None and scope != "*":
                clauses.append("scope IN ('global', ?)")
                params.append(scope)
            where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                "SELECT chunk_id, source_file, domain, scope, heading, content, vector "
                f"FROM chunks{where_sql}",
                params,
            ).fetchall()

        if not rows:
            return []

        cv = CountVectorizer(ngram_range=ngram_range, vocabulary=vocab)
        counts = cv.transform([query_text]).toarray()[0].astype(np.float32)
        if sublinear_tf:
            tf = np.zeros_like(counts, dtype=np.float32)
            nz = counts > 0
            tf[nz] = 1.0 + np.log(counts[nz])
        else:
            tf = counts

        q_vec = tf * idf
        norm = float(np.linalg.norm(q_vec))
        if norm > 0.0:
            q_vec = q_vec / norm

        doc_vectors = np.vstack(
            [np.frombuffer(row["vector"], dtype=np.float32) for row in rows]
        )
        scores = doc_vectors @ q_vec
        ranked_indices = np.argsort(-scores, kind="stable")

        results: list[RuleChunk] = []
        total_chars = 0
        for idx in ranked_indices:
            score = float(scores[int(idx)])
            if score < min_score:
                break
            row = rows[int(idx)]
            content = row["content"]
            if (
                max_chars is not None
                and results
                and total_chars + len(content) > max_chars
            ):
                break
            results.append(
                RuleChunk(
                    chunk_id=row["chunk_id"],
                    source_file=row["source_file"],
                    domain=row["domain"],
                    heading=row["heading"],
                    content=content,
                    scope=row["scope"],
                )
            )
            total_chars += len(content)
            if len(results) >= top_k:
                break
        return results
