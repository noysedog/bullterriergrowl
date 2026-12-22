"""Rotazione semplice di alerts.jsonl (append-only del matcher M4).

Quando supera max_bytes, viene spostato in `alerts.jsonl.<ts>.gz` e un nuovo file vuoto creato.
Teniamo ultime `keep` rotazioni. Non c'è stato persistente: l'unico "stato" è la lista dei .gz.
"""
from __future__ import annotations

import gzip
import logging
import os
import shutil
import time
from pathlib import Path

log = logging.getLogger(__name__)


def rotate(
    path: str | os.PathLike = "/var/lib/auditd-applet/alerts.jsonl",
    *,
    max_bytes: int = 10 * 1024 * 1024,
    keep: int = 10,
) -> dict:
    p = Path(path)
    report = {"rotated": False, "removed": 0, "size": 0}
    if not p.exists():
        return report
    size = p.stat().st_size
    report["size"] = size
    if size < max_bytes:
        return report

    ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    gz = p.with_name(f"{p.name}.{ts}.gz")
    with p.open("rb") as fin, gzip.open(str(gz), "wb", compresslevel=6) as fout:
        shutil.copyfileobj(fin, fout, 1024 * 1024)
    try:
        os.chmod(gz, 0o640)
    except PermissionError:
        pass
    # truncate il file corrente (preserva inode: altri tail non perdono l'handle)
    with p.open("w") as f:
        f.truncate(0)
    report["rotated"] = True
    report["archive"] = str(gz)

    # rimuovi i più vecchi oltre keep
    existing = sorted(p.parent.glob(f"{p.name}.*.gz"), key=lambda x: x.stat().st_mtime)
    while len(existing) > keep:
        existing.pop(0).unlink(missing_ok=True)
        report["removed"] += 1
    return report
