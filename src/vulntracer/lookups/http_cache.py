"""Ask free public data services for JSON, with a local cache."""

import hashlib
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from .. import __version__

Fetch = Callable[[str], dict[str, Any] | None]
"""Returns the answer, or None if the service does not know the item. Raises LookupFailed."""

_DAY = 24 * 60 * 60


class LookupFailed(Exception):
    """The service could not be asked, so the answer is unknown."""


class Lookup:
    def __init__(
        self,
        cache: Path,
        *,
        transport: httpx.BaseTransport | None = None,
        max_age_seconds: float = _DAY,
    ) -> None:
        self._folder = cache / "lookups"
        self._max_age = max_age_seconds
        self._client = httpx.Client(
            transport=transport,
            timeout=15,
            follow_redirects=True,
            headers={"User-Agent": f"vulntracer/{__version__}"},
        )

    def __call__(self, url: str) -> dict[str, Any] | None:
        path = self._folder / (hashlib.sha256(url.encode()).hexdigest() + ".json")
        if (cached := self._read(path)) is not None:
            return cached
        try:
            response = self._client.get(url)
            if response.status_code == 404:
                return None
            response.raise_for_status()
            data: dict[str, Any] = response.json()
        except (httpx.HTTPError, ValueError) as error:
            raise LookupFailed(str(error)) from error
        self._folder.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
        return data

    def _read(self, path: Path) -> dict[str, Any] | None:
        try:
            if time.time() - path.stat().st_mtime > self._max_age:
                return None
            data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
            return data
        except (OSError, ValueError):
            return None
