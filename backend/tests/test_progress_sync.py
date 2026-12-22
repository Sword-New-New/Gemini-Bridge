import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

from gemini_bridge.progress_sync import (
    PeerProgressCache,
    authorize_feed_request,
    feed_response_payload,
    instance_id,
)


class _FakeStore:
    def __init__(self, items):
        self._items = items

    def list_progress(self, limit=20):
        return list(self._items[:limit])


class ProgressSyncTests(unittest.TestCase):
    def test_auth_disabled_unauthorized_and_ok(self):
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            self.assertEqual(authorize_feed_request({}, d), "disabled")
            (d / "progress_sync.json").write_text(
                json.dumps({"label": "Laptop", "token": "a" * 32}),
                encoding="utf-8",
            )
            self.assertEqual(authorize_feed_request({}, d), "unauthorized")
            self.assertEqual(
                authorize_feed_request({"Authorization": "Bearer wrong"}, d),
                "unauthorized",
            )
            self.assertEqual(
                authorize_feed_request({"Authorization": f"Bearer {'a' * 32}"}, d),
                "ok",
            )

    def test_feed_payload_only_includes_safe_local_fields(self):
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "progress_sync.json").write_text(
                json.dumps({"label": "Laptop", "token": "t" * 32}),
                encoding="utf-8",
            )
            store = _FakeStore(
                [
                    {
                        "id": "p1",
                        "cid": "c1",
                        "sessionPath": "/app/chat1",
                        "projectId": "demo",
                        "stage": "edit",
                        "summary": "Editing",
                        "step": "step1",
                        "plan": [{"item": "Step 1", "status": "in_progress"}],
                        "needAttention": False,
                        "createdAt": "2026-12-22T02:00:00+00:00",
                        "secretExtra": "should-not-leak",
                    }
                ]
            )
            payload = feed_response_payload(store, d, "https://laptop.example")
            self.assertEqual(payload["peerLabel"], "Laptop")
            self.assertEqual(len(payload["items"]), 1)
            self.assertNotIn("secretExtra", payload["items"][0])

    def test_merge_peer_progress_no_collision_and_self_loop_guard(self):
        token = "s" * 32
        state = {"response": None}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                auth = self.headers.get("Authorization")
                if auth != f"Bearer {token}":
                    self.send_response(401)
                    self.end_headers()
                    return
                body = json.dumps(state["response"]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with TemporaryDirectory() as tmp:
                d = Path(tmp)
                (d / "progress_sync.json").write_text(
                    json.dumps(
                        {
                            "label": "Laptop",
                            "token": token,
                            "peers": [
                                {
                                    "label": "工位",
                                    "url": f"http://127.0.0.1:{port}/progress-feed",
                                    "token": token,
                                }
                            ],
                        }
                    ),
                    encoding="utf-8",
                )
                local_items = [
                    {
                        "id": "same-id",
                        "cid": "c1",
                        "sessionPath": "/app/shared",
                        "projectId": "localproj",
                        "stage": "explore",
                        "summary": "Local work",
                        "plan": [{"item": "L1", "status": "in_progress"}],
                        "needAttention": False,
                        "createdAt": "2026-12-22T02:00:00+00:00",
                    }
                ]
                # Remote has the SAME raw id and SAME sessionPath as local; must NOT collide!
                state["response"] = {
                    "v": 1,
                    "peerLabel": "工位机",
                    "instanceId": "remote-instance-123",
                    "items": [
                        {
                            "id": "same-id",
                            "cid": "c1",
                            "sessionPath": "/app/shared",
                            "projectId": "workproj",
                            "stage": "edit",
                            "summary": "Remote work",
                            "plan": [{"item": "W1", "status": "in_progress"}],
                            "needAttention": False,
                            "createdAt": "2026-12-22T02:05:00+00:00",
                        }
                    ],
                }
                cache = PeerProgressCache(timeout=1.0)
                merged = cache.merge(
                    d,
                    local_items,
                    self_origin="https://laptop.example",
                    sync_fetch=True,
                )
                self.assertEqual(len(merged), 2)
                self.assertEqual(merged[0]["summary"], "Remote work")
                self.assertEqual(merged[0]["peerLabel"], "工位")
                self.assertTrue(merged[0]["id"].startswith("peer:"))
                self.assertTrue(merged[0]["peerSource"].startswith("peer:"))
                self.assertEqual(merged[1]["summary"], "Local work")
                self.assertEqual(merged[1]["id"], "same-id")

                # Self-loop guard: if peer returns our own instanceId, skip it
                state["response"]["instanceId"] = instance_id(d, "https://laptop.example")
                cache2 = PeerProgressCache(timeout=1.0)
                merged_self = cache2.merge(
                    d,
                    local_items,
                    self_origin="https://laptop.example",
                    sync_fetch=True,
                )
                self.assertEqual(len(merged_self), 1)
                self.assertEqual(merged_self[0]["summary"], "Local work")
        finally:
            server.shutdown()
            server.server_close()

    def test_unreachable_peer_does_not_break_local(self):
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "progress_sync.json").write_text(
                json.dumps(
                    {
                        "label": "Laptop",
                        "token": "x" * 32,
                        "peers": [
                            {
                                "label": "离线工位",
                                "url": "http://127.0.0.1:1/progress-feed",
                                "token": "x" * 32,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            local = [{"id": "l1", "summary": "ok", "createdAt": "2026-12-22T02:00:00+00:00"}]
            cache = PeerProgressCache(timeout=0.3)
            out = cache.merge(d, local, sync_fetch=True)
            self.assertEqual(out, local)


if __name__ == "__main__":
    unittest.main()
