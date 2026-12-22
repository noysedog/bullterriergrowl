"""Helper HTTP minimale: solo stdlib, con backoff su 429/5xx e lettura degli header di rate limit.

User-Agent impostato a `auditd-applet/<ver> (+local)` così da essere identificabili lato CDN.
Nessuna chiave o dato della macchina va mai in URL o body.
"""
from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from . import __version__

log = logging.getLogger(__name__)

USER_AGENT = f"auditd-applet/{__version__} (+local)"


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body or b"null")


def request(
    method: str,
    url: str,
    *,
    auth_key: str | None = None,
    json_body: Any = None,
    form_body: dict[str, str] | None = None,
    timeout: float = 20.0,
    max_retries: int = 3,
) -> Response:
    """Esegue la richiesta, con retry esponenziale su 429/502/503/504 e errori di rete.

    Rispetta `Retry-After` se presente. Mai più di `max_retries` tentativi complessivi.
    Solleva RuntimeError se tutti i tentativi falliscono.
    """
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    elif form_body is not None:
        data = urllib.parse.urlencode(form_body).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if auth_key:
        headers["Auth-Key"] = auth_key

    last_err: Exception | None = None
    for attempt in range(1, max_retries + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return Response(r.status, {k.lower(): v for k, v in r.headers.items()}, r.read())
        except urllib.error.HTTPError as e:
            retry_after = int(e.headers.get("Retry-After", "0") or 0) if e.headers else 0
            if e.code in (429, 502, 503, 504) and attempt < max_retries:
                sleep_s = max(retry_after, 2 ** attempt)
                log.warning("http %s %s → %d, retry in %ds (tentativo %d/%d)",
                            method, url, e.code, sleep_s, attempt, max_retries)
                time.sleep(sleep_s)
                last_err = e
                continue
            raise RuntimeError(f"HTTP {e.code} per {url}: {e.reason}") from e
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            if attempt < max_retries:
                sleep_s = 2 ** attempt
                log.warning("http err %s per %s (tentativo %d/%d), retry in %ds", e, url, attempt, max_retries, sleep_s)
                time.sleep(sleep_s)
                last_err = e
                continue
            raise RuntimeError(f"rete fallita per {url}: {e}") from e
    raise RuntimeError(f"tentativi esauriti per {url}: {last_err}")
