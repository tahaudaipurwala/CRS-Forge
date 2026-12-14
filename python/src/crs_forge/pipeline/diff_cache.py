from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Iterable


@dataclass(frozen=True)
class DiffCacheExecutionStats:
    total_files: int
    cache_hits: int
    cache_misses: int
    compute_saved_pct: float
    aggregated_findings: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_file_sha256(file_path: str | Path) -> str:
    """Computes streaming SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with Path(file_path).open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class IncrementalSha256DiffCache:
    """Content-addressed SHA-256 scan cache to skip unchanged files across PRs."""

    def __init__(self, cache_path: str | Path, *, scanner_profile: str = "default-v1") -> None:
        self.cache_path = Path(cache_path)
        self.scanner_profile = scanner_profile
        self._entries: dict[str, list[dict[str, Any]]] = self._load()

    def _load(self) -> dict[str, list[dict[str, Any]]]:
        if not self.cache_path.is_file():
            return {}
        try:
            doc = json.loads(self.cache_path.read_text(encoding="utf-8"))
            entries = doc.get("entries")
            return entries if isinstance(entries, dict) else {}
        except Exception:
            return {}

    def save(self) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.cache_path.with_suffix(".tmp")
        payload = {"schema_version": "1.0", "entries": self._entries}
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(self.cache_path)

    def _cache_key(self, file_sha256: str) -> str:
        return f"{self.scanner_profile}:{file_sha256}"

    def scan_files_incremental(
        self,
        files: Iterable[str | Path],
        scan_fn: Callable[[Path], list[dict[str, Any]]],
    ) -> DiffCacheExecutionStats:
        """Scans only files whose SHA-256 content digest is absent from cache."""
        file_list = [Path(f) for f in files if Path(f).is_file()]
        hits = 0
        misses = 0
        all_findings: list[dict[str, Any]] = []

        for fpath in file_list:
            digest = compute_file_sha256(fpath)
            ckey = self._cache_key(digest)
            if ckey in self._entries:
                hits += 1
                cached_items = self._entries[ckey]
                # Re-bind current file path in case a file was renamed with identical content
                for item in cached_items:
                    bound = dict(item)
                    if "file_path" in bound:
                        bound["file_path"] = fpath.as_posix()
                    all_findings.append(bound)
            else:
                misses += 1
                fresh_items = scan_fn(fpath)
                self._entries[ckey] = list(fresh_items)
                all_findings.extend(fresh_items)

        if misses > 0 or not self.cache_path.exists():
            self.save()

        total = len(file_list)
        saved_pct = round((hits / total) * 100.0, 2) if total > 0 else 0.0
        return DiffCacheExecutionStats(
            total_files=total,
            cache_hits=hits,
            cache_misses=misses,
            compute_saved_pct=saved_pct,
            aggregated_findings=all_findings,
        )