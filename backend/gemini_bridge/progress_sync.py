"""Read-only, token-authenticated peer progress sync (never writes remote data to SQLite)."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

log = logging.getLogger(__name__)

CONFIG_NAME = "progress_sync.json"
MIN_TOKEN_LEN = 16
REFRESH_INTERVAL = 0.8
HTTP_TIMEOUT = 1.2
BACKOFF_STEPS = (2.0, 5.0, 10.0)
MAX_FEED_BYTES = 256 * 1024
MAX_MERGED_ITEMS = 30

_SAFE_ITEM_KEYS = (
    "id",
    "cid",
    "sessionPath",
    "projectId",
    "stage",
    "summary",
    "step",
    "plan",
    "needAttention",
    "createdAt",
)


def instance_id(directory: Path, origin: str | None = None) -> str:
    seed = f"{Path(directory).resolve()}|{origin or ''}|{socket.gethostname()}"
    return hashlib.sha256(seed.encode("utf-8", "ignore")).hexdigest()[:16]


def _peer_key(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8", "ignore")).hexdigest()[:8]


def _clean_text(value, limit: int = 40) -> str:
    return " ".join(str(value or "").split()).strip()[:limit]


def _valid_peer_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.hostname)


def _parse_iso_ms(value) -> float:
    if not value:
        return 0.0
    if isinstance(value, (int, float)):
        return float(value) * 1000.0 if value < 1e12 else float(value)
    text = str(value).strip()
    if not text:
        return 0.0
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text).timestamp() * 1000.0
    except ValueError:
        return 0.0


def sanitize_progress_item(item: dict) -> dict | None:
    if not isinstance(item, dict) or not item.get("id"):
        return None
    clean = {k: item.get(k) for k in _SAFE_ITEM_KEYS if k in item}
    if not isinstance(clean.get("plan"), list):
        clean["plan"] = []
    clean["needAttention"] = bool(clean.get("needAttention"))
    return clean


class _ConfigCache:
    def __init__(self):
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[tuple[int, int] | None, dict]] = {}

    def load(self, directory: Path) -> dict:
        path = Path(directory) / CONFIG_NAME
        key = str(path)
        try:
            st = path.stat()
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            sig = None
        with self._lock:
            cached = self._entries.get(key)
            if cached and cached[0] == sig:
                return cached[1]
        if sig is None:
            parsed = {"label": "", "token": "", "peers": []}
        else:
            parsed = self._parse_file(path)
        with self._lock:
            self._entries[key] = (sig, parsed)
        return parsed

    @staticmethod
    def _parse_file(path: Path) -> dict:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            log.warning("Could not parse %s; progress sync disabled", path)
            return {"label": "", "token": "", "peers": []}
        if not isinstance(raw, dict):
            return {"label": "", "token": "", "peers": []}
        token = str(raw.get("token") or "").strip()
        label = _clean_text(raw.get("label") or socket.gethostname(), 24)
        peers = []
        raw_peers = raw.get("peers")
        if isinstance(raw_peers, list):
            seen_urls = set()
            for entry in raw_peers[:8]:
                if not isinstance(entry, dict):
                    continue
                url = str(entry.get("url") or "").strip()
                if not _valid_peer_url(url) or url in seen_urls:
                    continue
                peer_token = str(entry.get("token") or token).strip()
                if len(peer_token) < MIN_TOKEN_LEN:
                    continue
                seen_urls.add(url)
                peers.append(
                    {
                        "key": _peer_key(url),
                        "url": url,
                        "token": peer_token,
                        "label": _clean_text(entry.get("label") or "", 24),
                    }
                )
        return {"label": label, "token": token, "peers": peers}


_config_cache = _ConfigCache()


def load_sync_config(directory: Path) -> dict:
    return _config_cache.load(Path(directory))


def authorize_feed_request(headers, directory: Path) -> str:
    """Return 'disabled', 'unauthorized', or 'ok' using constant-time bearer comparison."""
    cfg = load_sync_config(directory)
    expected = cfg.get("token") or ""
    if len(expected) < MIN_TOKEN_LEN:
        return "disabled"
    auth = ""
    if headers is not None:
        auth = str(headers.get("authorization") or headers.get("Authorization") or "").strip()
    if not auth.lower().startswith("bearer "):
        return "unauthorized"
    supplied = auth[7:].strip()
    if not supplied or not hmac.compare_digest(supplied, expected):
        return "unauthorized"
    return "ok"


def feed_response_payload(store, directory: Path, origin: str | None = None) -> dict:
    """Serialize ONLY local progress_updates (never re-broadcast remote peer data)."""
    cfg = load_sync_config(directory)
    local_items = store.list_progress(20) if store else []
    sanitized = []
    for item in local_items:
        clean = sanitize_progress_item(item)
        if clean is not None:
            sanitized.append(clean)
    return {
        "v": 1,
        "peerLabel": cfg.get("label") or socket.gethostname(),
        "instanceId": instance_id(directory, origin),
        "items": sanitized,
    }


class _PeerState:
    def __init__(self):
        self.items: list[dict] = []
        self.last_attempt: float = 0.0
        self.last_ok: float = 0.0
        self.failures: int = 0
        self.in_flight: bool = False

    def next_delay(self) -> float:
        if self.failures <= 0:
            return REFRESH_INTERVAL
        idx = min(self.failures - 1, len(BACKOFF_STEPS) - 1)
        return BACKOFF_STEPS[idx]


_direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _should_bypass_proxy(url: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").strip().lower()
    except ValueError:
        return False
    if not host:
        return False
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".ts.net"):
        return True
    parts = host.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        a, b = int(parts[0]), int(parts[1])
        if a == 100 and 64 <= b <= 127:  # Tailscale CGNAT range
            return True
    return False


class PeerProgressCache:
    """Non-blocking background fetcher for configured peers."""

    def __init__(self, *, timeout: float = HTTP_TIMEOUT):
        self._timeout = timeout
        self._lock = threading.Lock()
        self._states: dict[tuple[str, str], _PeerState] = {}

    def _open_url(self, req):
        if _should_bypass_proxy(req.full_url):
            return _direct_opener.open(req, timeout=self._timeout)
        return urllib.request.urlopen(req, timeout=self._timeout)

    def _fetch_one(self, state_key: tuple[str, str], peer: dict, self_id: str) -> None:
        req = urllib.request.Request(
            peer["url"],
            method="GET",
            headers={
                "Authorization": f"Bearer {peer['token']}",
                "Accept": "application/json",
            },
        )
        ok = False
        new_items: list[dict] = []
        try:
            with self._open_url(req) as resp:
                if resp.status == 200:
                    raw = resp.read(MAX_FEED_BYTES + 1)
                    if len(raw) <= MAX_FEED_BYTES:
                        data = json.loads(raw.decode("utf-8", "replace"))
                        if isinstance(data, dict) and isinstance(data.get("items"), list):
                            remote_id = str(data.get("instanceId") or "")
                            # Guard against accidentally configuring self as a peer.
                            if remote_id and remote_id == self_id:
                                ok = True
                                new_items = []
                            else:
                                remote_label = _clean_text(peer.get("label") or data.get("peerLabel") or "远程", 24)
                                source = f"peer:{peer['key']}"
                                for item in data["items"][:20]:
                                    clean = sanitize_progress_item(item)
                                    if clean is None:
                                        continue
                                    orig_id = str(clean["id"])
                                    clean["id"] = f"{source}:{orig_id}"
                                    clean["peerSource"] = source
                                    clean["peerLabel"] = remote_label
                                    new_items.append(clean)
                                ok = True
        except (OSError, ValueError, urllib.error.URLError):
            ok = False
        now = time.monotonic()
        with self._lock:
            st = self._states.get(state_key)
            if st is None:
                return
            st.in_flight = False
            st.last_attempt = now
            if ok:
                st.items = new_items
                st.last_ok = now
                st.failures = 0
            else:
                st.failures = min(st.failures + 1, 10)
                # Drop stale cached items if peer stays unreachable for 30+ minutes.
                if st.last_ok and now - st.last_ok > 1800:
                    st.items = []

    def merge(
        self,
        directory: Path,
        local_items: list[dict],
        *,
        limit: int = MAX_MERGED_ITEMS,
        self_origin: str | None = None,
        sync_fetch: bool = False,
    ) -> list[dict]:
        cfg = load_sync_config(directory)
        peers = cfg.get("peers") or []
        if not peers:
            return list(local_items[:limit])

        dir_key = str(Path(directory).resolve())
        self_id = instance_id(directory, self_origin)
        now = time.monotonic()
        active_keys = set()
        remote_items: list[dict] = []
        to_fetch: list[tuple[tuple[str, str], dict]] = []

        with self._lock:
            for peer in peers:
                skey = (dir_key, peer["key"])
                active_keys.add(skey)
                st = self._states.get(skey)
                if st is None:
                    st = _PeerState()
                    self._states[skey] = st
                if st.items:
                    remote_items.extend(st.items)
                if not st.in_flight and (st.last_attempt == 0.0 or now - st.last_attempt >= st.next_delay()):
                    st.in_flight = True
                    st.last_attempt = now
                    to_fetch.append((skey, peer))
            for stale_key in list(self._states):
                if stale_key[0] == dir_key and stale_key not in active_keys:
                    self._states.pop(stale_key, None)

        if to_fetch:
            if sync_fetch:
                for skey, peer in to_fetch:
                    self._fetch_one(skey, peer, self_id)
                remote_items = []
                with self._lock:
                    for peer in peers:
                        st = self._states.get((dir_key, peer["key"]))
                        if st and st.items:
                            remote_items.extend(st.items)
            else:
                for skey, peer in to_fetch:
                    threading.Thread(
                        target=self._fetch_one,
                        args=(skey, peer, self_id),
                        name=f"gb-progress-sync-{peer['key']}",
                        daemon=True,
                    ).start()

        if not remote_items:
            return list(local_items[:limit])

        merged: list[dict] = []
        seen_ids: set[str] = set()
        for item in local_items:
            item_id = str(item.get("id") or "")
            if item_id and item_id in seen_ids:
                continue
            if item_id:
                seen_ids.add(item_id)
            merged.append(item)
        for item in remote_items:
            item_id = str(item.get("id") or "")
            if item_id and item_id in seen_ids:
                continue
            if item_id:
                seen_ids.add(item_id)
            merged.append(item)

        merged.sort(key=lambda x: _parse_iso_ms(x.get("createdAt")), reverse=True)
        return merged[:limit]


_default_cache = PeerProgressCache()


def merge_peer_progress(
    directory: Path,
    local_items: list[dict],
    *,
    limit: int = MAX_MERGED_ITEMS,
    self_origin: str | None = None,
) -> list[dict]:
    return _default_cache.merge(directory, local_items, limit=limit, self_origin=self_origin)
