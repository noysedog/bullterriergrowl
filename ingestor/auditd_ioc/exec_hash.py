"""Cache SHA-256 per file eseguibili, chiave (path, inode, mtime_ns, size).

Thread-unsafe: l'ingestor è single-threaded per sorgente.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

_CACHE: dict[tuple[str, int, int, int], str] = {}
_MAX_BYTES = 128 * 1024 * 1024  # 128 MiB: oltre, non si hasha (eseguibili over-limit non ci interessano)


def sha256_of(path: str | os.PathLike) -> str | None:
    """Ritorna lo SHA-256 esadecimale del file, o None se non leggibile/troppo grande/non regolare."""
    p = Path(path)
    try:
        st = p.stat()
    except OSError:
        return None
    if not p.is_file() or st.st_size > _MAX_BYTES:
        return None
    key = (str(p), st.st_ino, st.st_mtime_ns, st.st_size)
    hit = _CACHE.get(key)
    if hit:
        return hit
    h = hashlib.sha256()
    try:
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return None
    hexd = h.hexdigest()
    _CACHE[key] = hexd
    # limita la cache a ~4k voci (sessione lunga di ingestor: ruota)
    if len(_CACHE) > 4096:
        for k in list(_CACHE.keys())[:1024]:
            _CACHE.pop(k, None)
    return hexd
