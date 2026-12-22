"""Interfaccia astratta `IOCSource` e dataclass `IOC`.

Una nuova sorgente si aggiunge creando una classe con attributo `name` (str, feed label) e
metodo `fetch()` che itera `IOC`. Nessun side effect fuori dalla rete HTTP.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator, Protocol, runtime_checkable


@dataclass(frozen=True)
class IOC:
    type: str                                # ip | domain | url | md5 | sha1 | sha256
    value: str                               # già normalizzato (minuscolo per dominio/hash)
    cls: str = "malicious"                   # malicious | anonymizer | suspicious
    confidence: int = 50                     # 0..100
    first_seen: float | None = None          # epoch sec
    last_seen: float | None = None           # epoch sec
    expires_at: float | None = None          # epoch sec; None → mai scade
    malware: str | None = None
    tags: tuple[str, ...] = field(default_factory=tuple)


@runtime_checkable
class IOCSource(Protocol):
    """Protocollo: una sorgente IOC.

    Un sync falliscono-senza-interrompere: `fetch()` può sollevare — l'orchestrator cattura
    e passa alla sorgente successiva, lasciando i dati esistenti al loro posto.
    """

    name: str                                # feed label, es. "abuse.ch:urlhaus"

    def fetch(self) -> Iterator[IOC]:        # pragma: no cover
        ...
