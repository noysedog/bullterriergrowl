"""Regole di gravità dalla spec §Regole di gravità (predefinite, configurabili):

- Alta (sev=2): class=malicious AND confidence >= 80 AND sources >= 2.
- Media (sev=1): confidence 50-79, oppure una sola fonte, oppure class=malicious ma non entra in alta.
- Bassa (sev=0): class in {suspicious, anonymizer}, oppure confidence < 50.

Nota: gli IOC scaduti NON arrivano qui (filtrati dalla query matcher).
"""
from __future__ import annotations


def compute(cls: str, confidence: int, sources: int) -> int:
    cls = (cls or "malicious").lower()
    if cls in ("suspicious", "anonymizer") or confidence < 50:
        return 0
    if cls == "malicious" and confidence >= 80 and sources >= 2:
        return 2
    return 1


# label legibili dall'applet / snapshot
LABELS = {0: "bassa", 1: "media", 2: "alta"}
