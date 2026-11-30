"""Path-confined lexical search and Python AST inspector for PR snapshot worktrees."""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass
from pathlib import Path

_SKIP_EXACT_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "__pycache__", ".agents_export", "html_compiled"}
)


@dataclass
class CodeSearchHit:
    """A single lexical match inside the snapshot worktree."""

    file_path: str
    line: int
    snippet: str


@dataclass
class FileAstSummary:
    """Extracted Python module symbols from AST inspection."""

    file_path: str
    imports: list[str]
    classes: list[str]
    functions: list[str]


def _should_skip_dir(dir_name: str) -> bool:
    return dir_name in _SKIP_EXACT_DIRS or dir_name.startswith("agents_corporativo")


class SnapshotCodeSearch:
    """Temporal-isolated lexical & AST search confined strictly to ``worktree_path``."""

    def __init__(self, worktree_path: Path) -> None:
        self.worktree_path = Path(worktree_path).resolve()

    def _resolve_safe(self, rel_path: str) -> Path:
        candidate = (self.worktree_path / rel_path).resolve()
        if not candidate.is_relative_to(self.worktree_path):
            raise ValueError(f"Path '{rel_path}' escapes snapshot worktree.")
        return candidate

    def read_file_safe(
        self,
        rel_path: str,
        start_line: int = 1,
        end_line: int = 120,
    ) -> str:
        """Read a bounded 1-indexed line slice from a file inside the worktree."""
        target = self._resolve_safe(rel_path)
        if not target.is_file():
            raise FileNotFoundError(f"File not found in snapshot worktree: {rel_path}")
        start = max(1, start_line)
        if end_line < start:
            return ""
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[start - 1 : end_line])

    def search_keyword(
        self,
        pattern: str,
        max_hits: int = 15,
        extensions: tuple[str, ...] = (".py", ".yml", ".yaml", ".md"),
    ) -> list[CodeSearchHit]:
        """Search matching files in the worktree for ``pattern`` up to ``max_hits``."""
        if max_hits <= 0 or not pattern:
            return []

        try:
            compiled = re.compile(pattern)
        except re.error:
            compiled = re.compile(re.escape(pattern))

        hits: list[CodeSearchHit] = []
        for root_str, dirnames, filenames in os.walk(self.worktree_path, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if not _should_skip_dir(d))
            root_path = Path(root_str)

            for filename in sorted(filenames):
                if extensions and not filename.endswith(extensions):
                    continue
                file_path = (root_path / filename).resolve()
                if not file_path.is_relative_to(self.worktree_path) or not file_path.is_file():
                    continue
                rel_posix = file_path.relative_to(self.worktree_path).as_posix()

                text = file_path.read_text(encoding="utf-8", errors="replace")
                for line_no, line in enumerate(text.splitlines(), start=1):
                    if compiled.search(line):
                        hits.append(
                            CodeSearchHit(
                                file_path=rel_posix,
                                line=line_no,
                                snippet=line.rstrip()[:200],
                            )
                        )
                        if len(hits) >= max_hits:
                            return hits
        return hits

    def inspect_python_symbols(
        self,
        rel_paths: list[str],
        max_files: int = 10,
    ) -> list[FileAstSummary]:
        """Parse Python files safely and extract imports, classes, and functions."""
        summaries: list[FileAstSummary] = []
        for rel_path in rel_paths[:max_files]:
            target = self._resolve_safe(rel_path)
            if not target.is_file() or target.suffix != ".py":
                continue

            norm_rel = target.relative_to(self.worktree_path).as_posix()
            source = target.read_text(encoding="utf-8", errors="replace")
            try:
                tree = ast.parse(source, filename=norm_rel)
            except SyntaxError:
                summaries.append(
                    FileAstSummary(
                        file_path=norm_rel,
                        imports=[],
                        classes=[],
                        functions=[],
                    )
                )
                continue

            imports: list[str] = []
            seen_imports: set[str] = set()
            classes_with_line: list[tuple[int, str]] = []
            funcs_with_line: list[tuple[int, str]] = []

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name not in seen_imports:
                            seen_imports.add(alias.name)
                            imports.append(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    prefix = "." * node.level
                    mod = f"{prefix}{node.module or ''}"
                    if mod and mod not in seen_imports:
                        seen_imports.add(mod)
                        imports.append(mod)
                elif isinstance(node, ast.ClassDef):
                    classes_with_line.append((node.lineno, node.name))
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    funcs_with_line.append((node.lineno, node.name))

            classes_with_line.sort(key=lambda item: item[0])
            funcs_with_line.sort(key=lambda item: item[0])

            summaries.append(
                FileAstSummary(
                    file_path=norm_rel,
                    imports=imports,
                    classes=[name for _, name in classes_with_line],
                    functions=[name for _, name in funcs_with_line],
                )
            )

        return summaries
