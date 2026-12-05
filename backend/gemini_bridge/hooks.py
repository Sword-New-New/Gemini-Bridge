"""Opt-in outbound event hooks with a transactional outbox.

Design constraints (deliberate):

* SQLite stays authoritative. Every activity row is written exactly as before;
  enabling hooks only *adds* a row to 'hook_outbox' inside the same
  transaction. Nothing about the approval flow changes when hooks are off.
* This module provides transport, not policy. The owner-supplied service that
  receives events (and answers approvals) is out of scope: see docs/HOOKS.md.
* Delivery is at-least-once. 'seq' is monotonic, so receivers deduplicate.
* A failing endpoint must never block a tool call: the worker is a separate
  thread, the batch is bounded, and exhausted retries are parked as dead
  letters instead of retrying forever.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sqlite3
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

CONFIG_NAME = "hooks.json"
DEFAULT_TIMEOUT = 5.0
DEFAULT_ATTEMPTS = 8
BATCH = 50
PRUNE_SECONDS = 7 * 86400
MAX_BODY_BYTES = 256 * 1024
MAX_LOG_CHARS = 2000

DECIDED_STATUS = {"approved", "denied", "expired", "cancelled", "stale"}

DEFAULT_CONFIG = {
    "webhook": {"enabled": False, "url": "", "secret": "", "timeout": DEFAULT_TIMEOUT},
    "jsonl": {"enabled": False, "path": "hooks.jsonl"},
    "controlSocket": {"enabled": False, "allowAdmin": False},
    "maxAttempts": DEFAULT_ATTEMPTS,
}

_cache_lock = threading.Lock()
_cache = {"mtime": None, "config": None, "directory": None}
_worker = None
_worker_stop = threading.Event()
_context = {"directory": None, "origin": None}


class HookError(ValueError):
    """Raised for invalid hook configuration."""


# --------------------------------------------------------------------- config


def config_path(directory):
    return Path(directory) / CONFIG_NAME


def _merge(base, update):
    merged = dict(base)
    for key, value in (update or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(directory, *, refresh=False):
    """Load hooks.json, merged over defaults, with environment overrides."""
    path = config_path(directory)
    try:
        mtime = path.stat().st_mtime
    except FileNotFoundError:
        mtime = None
    with _cache_lock:
        if (
            not refresh
            and _cache["config"] is not None
            and _cache["directory"] == str(directory)
            and _cache["mtime"] == mtime
        ):
            return _cache["config"]
    data = {}
    if mtime is not None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise HookError("hooks.json is not valid: %s" % exc) from exc
        if not isinstance(data, dict):
            raise HookError("hooks.json must contain an object.")
    config = _merge(DEFAULT_CONFIG, data)

    webhook = config["webhook"]
    url = os.environ.get("GEMINI_BRIDGE_WEBHOOK_URL") or str(webhook.get("url") or "")
    secret = os.environ.get("GEMINI_BRIDGE_WEBHOOK_SECRET") or str(webhook.get("secret") or "")
    if url:
        webhook["url"] = url
    if secret:
        webhook["secret"] = secret
    if url and not url.startswith(("http://", "https://")):
        raise HookError("webhook.url must start with http:// or https://")
    if webhook.get("enabled") and not url:
        raise HookError("webhook.enabled is true but webhook.url is empty.")
    if webhook.get("enabled") and not secret:
        raise HookError("webhook.enabled is true but webhook.secret is empty.")
    flag = os.environ.get("GEMINI_BRIDGE_CONTROL_SOCKET")
    if flag not in (None, ""):
        config["controlSocket"]["enabled"] = flag.lower() in ("1", "true", "yes", "on")
    try:
        config["maxAttempts"] = max(1, int(config.get("maxAttempts") or DEFAULT_ATTEMPTS))
        config["webhook"]["timeout"] = float(config["webhook"].get("timeout") or DEFAULT_TIMEOUT)
    except (TypeError, ValueError) as exc:
        raise HookError("hooks.json has invalid numeric values: %s" % exc) from exc
    with _cache_lock:
        _cache.update({"mtime": mtime, "config": config, "directory": str(directory)})
    return config


def webhook_enabled(directory):
    try:
        return bool(load_config(directory)["webhook"].get("enabled"))
    except HookError:
        return False


def sink_enabled(directory):
    # TODO(observability): an invalid hooks.json currently disables hooks
    # silently. Surface it once at startup (service lifespan) instead of letting
    # the owner wonder why nothing is delivered.
    try:
        config = load_config(directory)
    except HookError:
        return False
    return bool(config["webhook"].get("enabled") or config["jsonl"].get("enabled"))


def socket_enabled(directory):
    try:
        return bool(load_config(directory)["controlSocket"].get("enabled"))
    except HookError:
        return False


# ------------------------------------------------------------------- recording


def event_kind(action, status):
    if action == "policy.save":
        return "policy.saved"
    if status == "pending":
        return "approval.created"
    if status in DECIDED_STATUS:
        return "approval.decided"
    return "tool.finished"


def record(db, directory, aid, cid, project, action, status, summary, log=None, *, session_path=None):
    """Append an outbox row inside the caller's transaction.

    Called from Store.event so nothing is ever delivered that was not also
    written to the local audit table. No-op when no sink is configured.
    """
    if not sink_enabled(directory):
        return
    try:
        db.execute(
            "INSERT INTO hook_outbox(created,kind,aid,cid,project,action,status,summary,log,"
            "session_path) VALUES (?,?,?,?,?,?,?,?,?,"
            "COALESCE((SELECT session_path FROM approvals WHERE id=? AND cid=?),?))",
            (
                time.time(),
                event_kind(action, status),
                aid,
                cid,
                project,
                action,
                status,
                summary,
                (log or "")[:MAX_LOG_CHARS] or None,
                aid,
                cid,
                session_path,
            ),
        )
    except sqlite3.Error:
        # Hooks must never break the audit write itself.
        logger.exception("Could not record hook event")


# ------------------------------------------------------------------ delivery


def _iso(moment):
    return datetime.fromtimestamp(moment, tz=timezone.utc).isoformat()


def sign(secret, body):
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def verify(secret, body, signature):
    expected = sign(secret, body)
    if signature.startswith("sha256="):
        signature = signature[7:]
    return hmac.compare_digest(expected, signature.strip())


def build_event(row, *, origin=None, label=None, approval=None):
    data = {
        "approvalId": row["aid"],
        "connectionId": row["cid"],
        "source": label,
        "projectId": row["project"],
        "action": row["action"],
        "status": row["status"],
        "summary": row["summary"],
        "log": row["log"],
    }
    if row["session_path"] is not None:
        data["session"] = row["session_path"]
    if approval is not None:
        try:
            data["targets"] = json.loads(approval["targets"]) if approval["targets"] else []
        except ValueError:
            data["targets"] = []
        data["impact"] = approval["impact"]
        data["expiresAt"] = _iso(approval["expires"]) if approval["expires"] else None
        data["diff"] = approval["diff"]
        if approval["action"] == "run_command" and approval["args"]:
            try:
                data["command"] = json.loads(approval["args"]).get("command")
            except ValueError:
                pass
    return {
        "v": 1,
        "seq": int(row["seq"]),
        "kind": row["kind"],
        "instance": origin,
        "ts": _iso(row["created"]),
        "data": data,
    }


def _post(url, body, secret, timeout):
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": "gemini-bridge-hooks/1",
            "X-GB-Signature": "sha256=" + sign(secret, body),
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status


def _encode_event(event):
    """Encode the event, degrading oversized payloads in documented tiers."""
    def encode():
        return json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    body = encode()
    if len(body) <= MAX_BODY_BYTES:
        return body
    event["data"]["log"] = None
    event["data"]["truncated"] = True
    body = encode()
    if len(body) <= MAX_BODY_BYTES:
        return body
    event["data"]["diff"] = None
    body = encode()
    if len(body) <= MAX_BODY_BYTES:
        return body
    keep = {"approvalId", "connectionId", "source", "projectId", "action", "status", "session"}
    event["data"] = {key: value for key, value in event["data"].items() if key in keep}
    event["data"]["truncated"] = True
    body = encode()
    if len(body) <= MAX_BODY_BYTES:
        return body
    event["data"] = {
        "action": event["data"].get("action"),
        "status": event["data"].get("status"),
        "truncated": True,
    }
    return encode()


def _append_jsonl(path, event):
    with open(path, "a", encoding="utf-8") as sink:
        sink.write(json.dumps(event, ensure_ascii=False) + "\n")


def _deliver_one(row, config, directory, origin):
    # TODO(perf): a batch of N events opens N read connections just for payload
    # enrichment. Reuse one read connection per drain_once() call when the
    # event volume justifies it.
    connection = sqlite3.connect(str(Path(directory) / "control.sqlite3"), timeout=5)
    connection.row_factory = sqlite3.Row
    try:
        approval = None
        if row["aid"]:
            approval = connection.execute(
                "SELECT * FROM approvals WHERE id=?", (row["aid"],)
            ).fetchone()
        label_row = connection.execute(
            "SELECT label FROM connections WHERE id=?", (row["cid"],)
        ).fetchone()
        event = build_event(
            row,
            origin=origin,
            label=label_row["label"] if label_row else None,
            approval=approval,
        )
    finally:
        connection.close()
    body = _encode_event(event)
    webhook = config["webhook"]
    delivered = True
    if webhook.get("enabled"):
        _post(webhook["url"], body, str(webhook["secret"]), float(webhook["timeout"]))
    jsonl = config["jsonl"]
    if jsonl.get("enabled"):
        path = Path(str(jsonl.get("path") or "hooks.jsonl"))
        if not path.is_absolute():
            path = Path(directory) / path
        _append_jsonl(path, event)
    return delivered


def _pending_rows(directory, limit):
    """Read one batch through a short-lived connection: no write lock is taken."""
    connection = sqlite3.connect(str(Path(directory) / "control.sqlite3"), timeout=5)
    connection.row_factory = sqlite3.Row
    try:
        return connection.execute(
            "SELECT * FROM hook_outbox WHERE delivered=0 AND next_at<=? ORDER BY seq LIMIT ?",
            (time.time(), limit),
        ).fetchall()
    finally:
        connection.close()


def drain_once(directory, *, origin=None, limit=BATCH):
    """Deliver pending outbox rows once. Returns {delivered, failed, dead}.

    Delivery and bookkeeping are deliberately separated: the batch is read
    first, then each event is delivered *outside* any transaction and only its
    own status row is written afterwards in autocommit mode. A slow receiver
    therefore never holds the SQLite write lock (review feedback 2).
    """
    directory = str(directory)
    config = load_config(directory)
    if not (config["webhook"].get("enabled") or config["jsonl"].get("enabled")):
        return {"delivered": 0, "failed": 0, "dead": 0}
    origin = origin or _context.get("origin")
    rows = _pending_rows(directory, limit)
    stats = {"delivered": 0, "failed": 0, "dead": 0}
    if not rows:
        return stats
    # isolation_level=None: every UPDATE commits immediately, so the lock is
    # held for microseconds instead of across the whole network round-trip.
    connection = sqlite3.connect(
        str(Path(directory) / "control.sqlite3"), timeout=5, isolation_level=None
    )
    connection.row_factory = sqlite3.Row
    try:
        for row in rows:
            try:
                _deliver_one(row, config, directory, origin)
            except Exception as exc:  # noqa: BLE001 - any failure is a retry
                attempts = int(row["attempts"]) + 1
                if attempts >= config["maxAttempts"]:
                    connection.execute(
                        "UPDATE hook_outbox SET delivered=-1, attempts=? WHERE seq=?",
                        (attempts, row["seq"]),
                    )
                    stats["dead"] += 1
                    logger.warning("hook event %s parked as dead: %s", row["seq"], exc)
                else:
                    delay = min(300, 2 ** attempts)
                    connection.execute(
                        "UPDATE hook_outbox SET attempts=?, next_at=? WHERE seq=?",
                        (attempts, time.time() + delay, row["seq"]),
                    )
                    stats["failed"] += 1
                    logger.info("hook event %s retry in %ss: %s", row["seq"], delay, exc)
            else:
                connection.execute(
                    "UPDATE hook_outbox SET delivered=1, attempts=attempts+1 WHERE seq=?",
                    (row["seq"],),
                )
                stats["delivered"] += 1
    finally:
        connection.close()
    return stats


def prune(directory):
    cutoff = time.time() - PRUNE_SECONDS
    connection = sqlite3.connect(str(Path(directory) / "control.sqlite3"), timeout=5)
    try:
        cursor = connection.execute(
            "DELETE FROM hook_outbox WHERE delivered<>0 AND created<?", (cutoff,)
        )
        connection.commit()
        return cursor.rowcount
    finally:
        connection.close()


def ping(directory, *, origin=None):
    """Send one synthetic event so a receiver can be validated end to end."""
    config = load_config(directory, refresh=True)
    webhook = config["webhook"]
    if not webhook.get("enabled"):
        raise HookError("webhook is not enabled in hooks.json")
    event = {
        "v": 1,
        "seq": 0,
        "kind": "hook.test",
        "instance": origin,
        "ts": _iso(time.time()),
        "data": {"message": "gemini-bridge hook test"},
    }
    body = json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    status_code = _post(webhook["url"], body, str(webhook["secret"]), float(webhook["timeout"]))
    return {"status": status_code, "url": webhook["url"]}


def status(directory):
    config = load_config(directory, refresh=True)
    webhook = dict(config["webhook"])
    if webhook.get("secret"):
        webhook["secret"] = "***"
    counts = {"pending": 0, "delivered": 0, "dead": 0}
    path = Path(directory) / "control.sqlite3"
    if path.is_file():
        connection = sqlite3.connect(str(path), timeout=5)
        try:
            for key, query in (
                ("pending", "SELECT count(*) FROM hook_outbox WHERE delivered=0"),
                ("delivered", "SELECT count(*) FROM hook_outbox WHERE delivered=1"),
                ("dead", "SELECT count(*) FROM hook_outbox WHERE delivered=-1"),
            ):
                try:
                    counts[key] = connection.execute(query).fetchone()[0]
                except sqlite3.Error:
                    counts[key] = None
        finally:
            connection.close()
    return {
        "config": config_path(directory).as_posix(),
        "webhook": webhook,
        "jsonl": config["jsonl"],
        "controlSocket": config["controlSocket"],
        "maxAttempts": config["maxAttempts"],
        "outbox": counts,
    }


# -------------------------------------------------------------------- worker


def _loop(directory, origin):
    # TODO(config): drain interval and prune window are hardcoded; expose them in
    # hooks.json if receivers ever need tighter latency or longer retention.
    next_prune = 0.0
    while not _worker_stop.wait(1.0):
        try:
            drain_once(directory, origin=origin)
            if time.time() >= next_prune:
                prune(directory)
                next_prune = time.time() + 3600
        except Exception:  # noqa: BLE001 - keep the worker alive
            logger.exception("hook worker iteration failed")


def start(directory, *, origin=None):
    """Start the delivery worker when at least one sink is enabled."""
    global _worker
    directory = Path(directory)
    _context.update({"directory": str(directory), "origin": origin})
    if not sink_enabled(directory):
        return None
    if _worker is not None and _worker.is_alive():
        return _worker
    _worker_stop.clear()
    _worker = threading.Thread(
        target=_loop, args=(str(directory), origin), name="gb-hook-worker", daemon=True
    )
    _worker.start()
    logger.info("hook worker started for %s", directory)
    return _worker


def stop():
    _worker_stop.set()
    global _worker
    if _worker is not None:
        _worker.join(timeout=5)
        _worker = None
