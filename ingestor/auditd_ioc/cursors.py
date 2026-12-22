"""Cursore inode+offset per leggere file in append (ulogd JSON, audit.log) con resistenza a rotazione.

Il cursore si salva in `meta` come JSON. Al prossimo giro:
  - stesso inode e offset ≤ dimensione: riprende dove aveva lasciato;
  - inode diverso o file più corto: il file è ruotato o troncato → ricomincia da 0 e aggiorna inode.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from .db import meta_get, meta_set


@dataclass(frozen=True)
class Cursor:
    inode: int
    offset: int

    @classmethod
    def from_json(cls, s: str | None) -> "Cursor":
        if not s:
            return cls(0, 0)
        d = json.loads(s)
        return cls(int(d.get("inode", 0)), int(d.get("offset", 0)))

    def to_json(self) -> str:
        return json.dumps({"inode": self.inode, "offset": self.offset})


def load(con, key: str) -> Cursor:
    return Cursor.from_json(meta_get(con, key))


def save(con, key: str, cur: Cursor) -> None:
    meta_set(con, key, cur.to_json())


def read_new_lines(path: str | os.PathLike, cur: Cursor) -> tuple[Iterator[bytes], Cursor]:
    """Ritorna (iteratore su righe nuove, cursore aggiornato).

    L'iteratore va consumato PRIMA di salvare il cursore: il chiamante decide se avanzare
    il cursore riga per riga (atomicamente nel DB) oppure a fine blocco.

    Qui apriamo il file e, se non ruotato, facciamo seek(cur.offset) e yield delle righe
    terminate da '\\n'. Se ruotato (inode diverso o dim < offset) ricominciamo da 0.
    """
    p = Path(path)
    if not p.exists():
        return iter(()), cur
    st = p.stat()
    new_inode = st.st_ino
    start = cur.offset if (new_inode == cur.inode and st.st_size >= cur.offset) else 0

    def _iter():
        with p.open("rb") as f:
            f.seek(start)
            for line in f:                               # itera riga per riga
                if not line.endswith(b"\n"):
                    break                                # riga parziale: lascia per il giro dopo
                yield line

    # Il nuovo offset è calcolato DAL CHIAMANTE man mano che consuma righe (vedi helper qui sotto).
    # Qui ritorno il cursore "di partenza" per permettere al chiamante di aggiornarlo con precisione.
    return _iter(), Cursor(new_inode, start)


def advance(cur: Cursor, line: bytes) -> Cursor:
    """Avanza il cursore della lunghezza (in byte) di una riga consumata."""
    return Cursor(cur.inode, cur.offset + len(line))
