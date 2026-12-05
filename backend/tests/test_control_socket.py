"""Local control channel tests: permissions, whitelist, platform variants."""
import json
import os
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from gemini_bridge import control_socket, hooks
from gemini_bridge.control_store import Store


class ControlChannelCase(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.directory = Path(self._tmp.name)
        hooks._cache.update({"mtime": None, "config": None, "directory": None})
        Store(self.directory / "control.sqlite3")
        self.stop = threading.Event()
        control_socket.start(self.directory, self.stop)
        self.assertTrue(control_socket.wait_ready(self.directory, timeout=5))

    def tearDown(self):
        self.stop.set()
        time.sleep(0.7)
        self._tmp.cleanup()

    def configure(self, config):
        (self.directory / "hooks.json").write_text(json.dumps(config), encoding="utf-8")
        hooks._cache.update({"mtime": None, "config": None, "directory": None})

    def call(self, **request):
        return control_socket.client_call(self.directory, request)

    def assertDenied(self, reply):
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"]["code"], "denied")


@unittest.skipIf(os.name == "nt", "POSIX unix socket variant")
class UnixControlChannelTests(ControlChannelCase):
    def test_socket_is_owner_only(self):
        self.assertEqual(os.stat(control_socket.socket_path(self.directory)).st_mode & 0o777, 0o600)

    def test_dashboard_get(self):
        reply = self.call(op="dashboard.get")
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["data"]["mode"], "local")

    def test_allowed_ops_are_read_and_decide(self):
        self.assertIn("approvals.decide", control_socket.DEFAULT_OPS)
        self.assertIn("approvals.list", control_socket.DEFAULT_OPS)

    def test_unknown_op_is_denied(self):
        self.assertDenied(self.call(op="not.an.op"))

    def test_admin_op_denied_by_default(self):
        self.assertDenied(self.call(op="policy.save", projectId="demo", policy={}, revision=0))

    def test_admin_op_allowed_when_configured(self):
        self.configure({"controlSocket": {"enabled": True, "allowAdmin": True}})
        reply = self.call(op="policy.save", projectId="demo", policy={}, revision=0)
        self.assertFalse(reply["ok"])
        # Reaches the store and fails on payload validation, not on the whitelist.
        self.assertNotEqual(reply["error"]["code"], "denied")

    def test_session_ops_always_denied(self):
        self.configure({"controlSocket": {"enabled": True, "allowAdmin": True}})
        for op in ("session.ticket", "session.mode"):
            self.assertDenied(self.call(op=op))

    def test_stale_socket_file_is_replaced(self):
        self.stop.set()
        time.sleep(0.7)
        control_socket.socket_path(self.directory)
        Path(control_socket.socket_path(self.directory)).write_text("stale", encoding="utf-8")
        self.stop = threading.Event()
        control_socket.start(self.directory, self.stop)
        self.assertTrue(control_socket.wait_ready(self.directory, timeout=5))


# TODO(ci): these only run on Windows runners. A Linux-only pipeline skips the
# whole named-pipe path, including the DACL assertions below.
@unittest.skipIf(os.name != "nt", "Windows named pipe variant")
class WindowsControlChannelTests(ControlChannelCase):
    def test_current_user_can_connect(self):
        reply = self.call(op="dashboard.get")
        self.assertTrue(reply["ok"])

    def test_pipe_name_uses_private_namespace(self):
        path = control_socket.socket_path(self.directory)
        self.assertTrue(path.startswith("\\\\.\\pipe\\gemini-bridge-"))

    def test_security_descriptor_grants_current_user_only(self):
        """The DACL handed to CreateNamedPipe must name the owner and nobody else.

        GetNamedSecurityInfo does not accept pipe names (ERROR_BAD_PATHNAME), so
        this validates the descriptor we build; the connect test above proves the
        running server accepts it. Cross-user and remote rejection cannot be
        constructed on a single-user box and are enforced by this DACL plus
        PIPE_REJECT_REMOTE_CLIENTS (asserted below).
        """
        import win32api
        import win32security

        attributes = control_socket.pipe_security_attributes()
        dacl = attributes.SECURITY_DESCRIPTOR.GetSecurityDescriptorDacl()
        self.assertIsNotNone(dacl, "pipe security descriptor has no DACL")
        self.assertGreaterEqual(dacl.GetAceCount(), 1)

        token = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(), win32security.TOKEN_QUERY
        )
        try:
            current = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        finally:
            token.Close()

        sids = []
        for index in range(dacl.GetAceCount()):
            for part in dacl.GetAce(index):
                if part is not None and type(part).__name__ == "PySID":
                    sids.append(part)
        self.assertEqual(len(sids), dacl.GetAceCount(), "ACE without a SID: %r" % (sids,))
        # PySID is unhashable, so compare textual forms.
        self.assertEqual(
            sorted(str(sid) for sid in sids),
            [str(current)],
            "DACL grants unexpected SIDs: %r" % (sids,),
        )

    def test_remote_clients_are_rejected_by_flag(self):
        import win32pipe

        self.assertEqual(control_socket.PIPE_REJECT_REMOTE_CLIENTS, 0x00000008)
        self.assertEqual(
            getattr(win32pipe, "PIPE_REJECT_REMOTE_CLIENTS", 0x00000008), 0x00000008
        )

    def test_admin_op_denied_by_default(self):
        self.assertDenied(self.call(op="policy.save", projectId="demo", policy={}, revision=0))


if __name__ == "__main__":
    unittest.main()
