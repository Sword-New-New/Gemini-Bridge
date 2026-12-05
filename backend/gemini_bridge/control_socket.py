"""Local-only control surface for owner-supplied approval services.

The native messaging host is the browser channel; this module adds a second
transport for *any* local program the owner trusts (for example a manager
daemon that receives webhook events and answers approvals).

Two rules keep this safe:

* It never listens on the network. POSIX uses an AF_UNIX socket inside the
  owner-only state directory; Windows uses a named pipe owned by the user.
* The protocol is the same Native Messaging v1 envelope already documented in
  docs/PROTOCOL.md, so no new capability is introduced - only a new wire.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import struct
import threading
import time
from pathlib import Path

from . import hooks, native_host

logger = logging.getLogger(__name__)

SOCKET_NAME = "control.sock"
MAX_REQUEST = native_host.MAX_REQUEST
MAX_REPLY = native_host.MAX_REPLY

# Local automation may read session metadata through dashboard.get.
# Ticket issuance and session permission changes stay on the native host.
DEFAULT_OPS = frozenset({
    "dashboard.get",
    "approvals.list",
    "approvals.decide",
    "activity.list",
    "calls.stop",
})
ADMIN_OPS = frozenset({"policy.save", "projects.add", "path.reveal"})
ALWAYS_DENIED = frozenset({"session.ticket", "session.mode"})


def allowed_ops(directory):
    """Operations this control channel currently accepts."""
    try:
        admin = bool(hooks.load_config(directory)["controlSocket"].get("allowAdmin"))
    except hooks.HookError:
        # A broken hooks.json must never widen access.
        admin = False
    return DEFAULT_OPS | (ADMIN_OPS if admin else frozenset())


def _permitted(request, directory):
    if not isinstance(request, dict):
        return False
    op = request.get("op")
    if not isinstance(op, str) or op in ALWAYS_DENIED:
        return False
    return op in allowed_ops(directory)


def socket_path(directory):
    directory = Path(directory)
    if os.name == "nt":
        digest = hashlib.sha1(str(directory).encode("utf-8")).hexdigest()[:16]
        return "\\\\.\\pipe\\gemini-bridge-" + digest
    return str(directory / SOCKET_NAME)


def _encode(reply):
    payload = json.dumps(reply, ensure_ascii=False).encode("utf-8")
    if len(payload) > MAX_REPLY:
        payload = json.dumps(native_host.error("too_large", "Reply exceeded its limit.")).encode()
    return struct.pack("=I", len(payload)) + payload


def handle_stream(read, write, directory):
    """Serve the native v1 frame protocol over arbitrary blocking streams."""
    while True:
        header = read(4)
        if not header or len(header) != 4:
            return
        length = struct.unpack("=I", header)[0]
        if not 0 < length <= MAX_REQUEST:
            write(_encode(native_host.error("bad_length", "Invalid message size.")))
            return
        message = read(length)
        if message is None or len(message) != length:
            return
        try:
            request = json.loads(message)
        except (ValueError, RecursionError):
            write(_encode(native_host.error("invalid_json", "Expected a JSON object.")))
            continue
        if not _permitted(request, directory):
            op = request.get("op") if isinstance(request, dict) else None
            logger.warning("control channel denied op %r", op)
            write(_encode(native_host.error("denied", "Control channel does not allow this operation.")))
            continue
        write(_encode(native_host.dispatch(request, directory)))


def _read_exact(recv, size):
    chunks = []
    while size > 0:
        chunk = recv(size)
        if not chunk:
            return None
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)


def client_call(directory, request, *, timeout=5.0):
    """Send one v1 request to the control socket and return the decoded reply."""
    request = {"v": 1, **request}
    payload = json.dumps(request, ensure_ascii=False).encode("utf-8")
    if not 0 < len(payload) <= MAX_REQUEST:
        raise ValueError("Request is too large for the control channel.")
    frame = struct.pack("=I", len(payload)) + payload
    if os.name == "nt":
        return _pipe_call(socket_path(directory), frame, timeout)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        connection.connect(socket_path(directory))
        connection.sendall(frame)
        header = _read_exact(connection.recv, 4)
        if not header:
            raise ConnectionError("Control socket closed before replying.")
        body = _read_exact(connection.recv, struct.unpack("=I", header)[0])
        if body is None:
            raise ConnectionError("Control socket closed mid-reply.")
        return json.loads(body)


# ------------------------------------------------------------------- POSIX


def _serve_unix(directory, stop_event, path):
    if os.path.exists(path) or os.path.islink(path):
        try:
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.settimeout(0.5)
            try:
                probe.connect(path)
            finally:
                probe.close()
        except OSError:
            os.unlink(path)
        else:
            raise RuntimeError("Another control socket is already accepting at %s" % path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(path)
        os.chmod(path, 0o600)
        server.listen(8)
        server.settimeout(0.5)
        logger.info("control socket listening at %s", path)
        while not stop_event.is_set():
            try:
                connection, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=_handle_unix, args=(connection, directory), daemon=True
            ).start()
    finally:
        server.close()
        try:
            os.unlink(path)
        except OSError:
            pass


def _handle_unix(connection, directory):
    with connection:
        connection.settimeout(300)
        try:
            handle_stream(
                lambda size: _read_exact(connection.recv, size),
                connection.sendall,
                directory,
            )
        except (OSError, TimeoutError):
            pass


# ----------------------------------------------------------------- Windows


PIPE_REJECT_REMOTE_CLIENTS = 0x00000008


def pipe_security_attributes():
    """SECURITY_ATTRIBUTES whose DACL grants the current user only.

    The control channel can approve commands and edit policies, so the pipe
    must not inherit the default DACL (which may include other local groups).
    Combined with PIPE_REJECT_REMOTE_CLIENTS this keeps approvals to the
    interactive owner (review feedback 3).
    """
    import win32api
    import win32con
    import win32security

    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(), win32security.TOKEN_QUERY
    )
    try:
        sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    finally:
        token.Close()
    dacl = win32security.ACL()
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, win32con.GENERIC_ALL, sid)
    descriptor = win32security.SECURITY_DESCRIPTOR()
    descriptor.SetSecurityDescriptorDacl(True, dacl, False)
    attributes = win32security.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = descriptor
    return attributes


def _pipe_call(path, frame, timeout):
    import pywintypes
    import win32file
    import win32pipe

    # The server publishes one instance at a time, so a client that arrives in
    # the tiny gap between two instances sees ERROR_PIPE_BUSY / FILE_NOT_FOUND.
    deadline = time.monotonic() + timeout
    while True:
        try:
            handle = win32file.CreateFile(
                path,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                0,
                None,
            )
            break
        except pywintypes.error as exc:
            if exc.winerror not in (2, 231) or time.monotonic() >= deadline:
                raise
            try:
                win32pipe.WaitNamedPipe(path, 100)
            except pywintypes.error:
                time.sleep(0.02)
    try:
        win32file.WriteFile(handle, frame)
        _, header = win32file.ReadFile(handle, 4)
        size = struct.unpack("=I", header)[0]
        _, body = win32file.ReadFile(handle, size)
        return json.loads(body)
    finally:
        win32file.CloseHandle(handle)


def _serve_pipe(directory, stop_event, path):
    try:
        import pywintypes
        import win32file
        import win32pipe
    except ImportError as exc:  # pragma: no cover - Windows only
        raise RuntimeError(
            "The Windows control channel requires pywin32 (pip install pywin32). "
            "The browser native host keeps working without it."
        ) from exc

    # TODO(windows): the server publishes one pipe instance at a time, so
    # concurrent clients fall back to ERROR_PIPE_BUSY retries. Serve several
    # instances (or a listener thread per instance) if a workbench ever needs
    # parallel decisions.
    # TODO(windows): cross-user and remote rejection are enforced by the DACL and
    # PIPE_REJECT_REMOTE_CLIENTS but could not be exercised on a single-user box;
    # verify on a multi-user host or a domain-joined machine.
    attributes = pipe_security_attributes()
    reject_remote = getattr(win32pipe, "PIPE_REJECT_REMOTE_CLIENTS", PIPE_REJECT_REMOTE_CLIENTS)
    logger.info("control pipe listening at %s", path)
    while not stop_event.is_set():
        # PIPE_REJECT_REMOTE_CLIENTS belongs to dwPipeMode; putting it in
        # dwOpenMode makes CreateNamedPipe fail with ERROR_INVALID_PARAMETER
        # (verified on Windows 11 10.0.26300).
        pipe = win32pipe.CreateNamedPipe(
            path,
            win32pipe.PIPE_ACCESS_DUPLEX,
            win32pipe.PIPE_TYPE_BYTE
            | win32pipe.PIPE_READMODE_BYTE
            | win32pipe.PIPE_WAIT
            | reject_remote,
            win32pipe.PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            attributes,
        )
        try:
            win32pipe.ConnectNamedPipe(pipe, None)
        except pywintypes.error:
            win32file.CloseHandle(pipe)
            continue

        def read(size, handle=pipe):
            _, data = win32file.ReadFile(handle, size)
            return data

        def write(data, handle=pipe):
            win32file.WriteFile(handle, data)

        try:
            handle_stream(read, write, directory)
        except pywintypes.error:
            pass
        finally:
            try:
                win32pipe.DisconnectNamedPipe(pipe)
            except pywintypes.error:
                pass
            win32file.CloseHandle(pipe)


# ------------------------------------------------------------------ control


def start(directory, stop_event=None):
    """Start the control listener in a daemon thread (no-op if unsupported)."""
    directory = Path(directory)
    stop_event = stop_event or threading.Event()
    path = socket_path(directory)
    target = _serve_pipe if os.name == "nt" else _serve_unix
    thread = threading.Thread(
        target=_guard, args=(target, directory, stop_event, path), name="gb-control", daemon=True
    )
    thread.start()
    return thread


def _guard(target, directory, stop_event, path):
    try:
        target(directory, stop_event, path)
    except Exception:  # noqa: BLE001 - a broken control channel must not kill the service
        logger.exception("control channel stopped unexpectedly")


def wait_ready(directory, timeout=5.0):
    """Wait until the listener accepts connections (used by tests and CLI)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            client_call(directory, {"op": "dashboard.get"}, timeout=1.0)
            return True
        except (OSError, ValueError, ConnectionError):
            time.sleep(0.05)
    return False
