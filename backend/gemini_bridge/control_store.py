"""Local owner control plane. SQLite write transactions arbitrate every approval decision."""

import json
import re
import sqlite3
import time
import uuid
from contextlib import closing, contextmanager

from . import hooks
from .command_policy import command_approval, command_prefix, valid_prefixes
from .note_routing import NoteRouting, Problem, stamp

MODES = {"allow", "ask", "deny"}
SESSION_MODES = {"inherit", "readonly", "ask", "disabled"}
KEYS = {"read", "write", "delete", "push", "power"}
TTL = 600


class Store(NoteRouting):
    def __init__(self, path, *, note_instance=""):
        self.note_instance = note_instance
        self.path = path
        with self.tx() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS connections(id TEXT PRIMARY KEY,label TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS catalogs(instance TEXT PRIMARY KEY,data TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS current_links(instance TEXT,cid TEXT,PRIMARY KEY(instance,cid));
                CREATE TABLE IF NOT EXISTS chat_sessions(
                    cid TEXT NOT NULL, chat_path TEXT NOT NULL, token TEXT NOT NULL UNIQUE,
                    mode TEXT NOT NULL DEFAULT 'inherit', revision INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY(cid,chat_path));
                CREATE TABLE IF NOT EXISTS policies(cid TEXT,project TEXT,revision INTEGER,data TEXT,
                    PRIMARY KEY(cid,project));
                CREATE TABLE IF NOT EXISTS approvals(
                    id TEXT PRIMARY KEY, instance TEXT, cid TEXT, project TEXT, action TEXT,
                    targets TEXT, impact TEXT, diff TEXT, args TEXT, snapshot TEXT, revision INTEGER,
                    created REAL, expires REAL, status TEXT, result TEXT, session_path TEXT);
                CREATE INDEX IF NOT EXISTS approvals_state ON approvals(instance,status);
                CREATE TABLE IF NOT EXISTS owner_notes(
                    id TEXT PRIMARY KEY, cid TEXT NOT NULL, text TEXT NOT NULL, mode TEXT NOT NULL,
                    status TEXT NOT NULL, created_at REAL NOT NULL, delivered_at REAL, delivered_tool TEXT,
                    sender TEXT NOT NULL DEFAULT 'owner');
                CREATE INDEX IF NOT EXISTS owner_notes_queue ON owner_notes(status,created_at);
                CREATE TABLE IF NOT EXISTS activity(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, aid TEXT, cid TEXT, project TEXT,
                    action TEXT, status TEXT, created REAL, summary TEXT, log TEXT);
                CREATE TABLE IF NOT EXISTS active_tool_calls(
                    instance TEXT NOT NULL, id TEXT NOT NULL, project TEXT NOT NULL,
                    action TEXT NOT NULL, started REAL NOT NULL, summary TEXT, PRIMARY KEY(instance,id));
                CREATE TABLE IF NOT EXISTS local_job_controls(
                    instance TEXT, id TEXT, approval_id TEXT, cid TEXT, requested INTEGER DEFAULT 0,
                    finished REAL, outcome TEXT, session_path TEXT, PRIMARY KEY(instance,id));
                CREATE TABLE IF NOT EXISTS last_tool_calls(
                    instance TEXT PRIMARY KEY, id TEXT NOT NULL, project TEXT NOT NULL,
                    action TEXT NOT NULL, status TEXT NOT NULL, finished REAL NOT NULL, summary TEXT);
                CREATE TABLE IF NOT EXISTS handles(
                    id TEXT, kind TEXT, cid TEXT, project TEXT, permission TEXT, target TEXT,
                    PRIMARY KEY(id,kind));
                CREATE TABLE IF NOT EXISTS hook_outbox(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, created REAL, kind TEXT,
                    aid TEXT, cid TEXT, project TEXT, action TEXT, status TEXT,
                    summary TEXT, log TEXT, attempts INTEGER DEFAULT 0,
                    next_at REAL DEFAULT 0, delivered INTEGER DEFAULT 0, session_path TEXT);
                CREATE INDEX IF NOT EXISTS hook_outbox_pending
                    ON hook_outbox(delivered, next_at);
            """)
        with self.tx() as db:
            self.migrate_notes(db)
            cols = {row["name"] for row in db.execute("PRAGMA table_info(chat_sessions)").fetchall()}
            if "mode" not in cols:
                db.execute("ALTER TABLE chat_sessions ADD COLUMN mode TEXT NOT NULL DEFAULT 'inherit'")
            if "revision" not in cols:
                db.execute("ALTER TABLE chat_sessions ADD COLUMN revision INTEGER NOT NULL DEFAULT 1")
            for tbl in ("active_tool_calls", "last_tool_calls"):
                tcols = {row["name"] for row in db.execute(f"PRAGMA table_info({tbl})").fetchall()}
                if "summary" not in tcols:
                    db.execute(f"ALTER TABLE {tbl} ADD COLUMN summary TEXT")
            for table in ("approvals", "hook_outbox", "local_job_controls"):
                columns = {row["name"] for row in db.execute(f"PRAGMA table_info({table})")}
                if "session_path" not in columns:
                    db.execute(f"ALTER TABLE {table} ADD COLUMN session_path TEXT")

    @contextmanager
    def tx(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db
        finally:
            db.close()

    def chat_ticket(self, instance, cid, path, draft_token=None, *, lookup_only=False):
        """Local control plane only. The first registration opts this connection into ticket checks."""
        permanent = isinstance(path, str) and re.fullmatch(r"/(?:u/\d+/)?app/[\w-]{1,160}", path)
        if not permanent and not (isinstance(path, str) and re.fullmatch(r"draft:[0-9a-f-]{36}", path)):
            raise Problem("invalid_request", "无效的聊天路径。")
        if not isinstance(cid, str) or (draft_token is not None and not isinstance(draft_token, str)):
            raise Problem("invalid_request", "无效的连接或草稿凭证。")
        with self.tx() as db:
            if not db.execute("SELECT 1 FROM current_links WHERE instance=? AND cid=?", (instance, cid)).fetchone():
                raise Problem("not_found", "连接已失效，请重新选择连接。")
            row = db.execute(
                "SELECT token, mode, revision FROM chat_sessions WHERE cid=? AND chat_path=?", (cid, path)
            ).fetchone()
            if row:
                if draft_token and row["token"] != draft_token:
                    raise Problem("conflict", "当前草稿与本聊天的凭证不一致，请检查后再填入。")
                return {"sessionToken": row["token"], "mode": row["mode"], "revision": row["revision"]}
            if lookup_only:
                return {"sessionToken": None}
            if draft_token:
                if not permanent:
                    drow = db.execute(
                        "SELECT mode, revision FROM chat_sessions WHERE cid=? AND token=? AND chat_path LIKE 'draft:%'",
                        (cid, draft_token),
                    ).fetchone()
                    if drow:
                        return {"sessionToken": draft_token, "mode": drow["mode"], "revision": drow["revision"]}
                    raise Problem("conflict", "草稿凭证不属于此连接的新聊天。")
                updated = db.execute(
                    "UPDATE chat_sessions SET chat_path=? WHERE cid=? AND token=? AND chat_path LIKE 'draft:%' "
                    "RETURNING mode, revision",
                    (path, cid, draft_token),
                ).fetchone()
                if not updated:
                    raise Problem("conflict", "凭证与当前聊天不匹配。")
                return {"sessionToken": draft_token, "mode": updated["mode"], "revision": updated["revision"]}
            token = str(uuid.uuid4())
            db.execute(
                "INSERT INTO chat_sessions(cid,chat_path,token,mode,revision) VALUES (?,?,?,'inherit',1)",
                (cid, path, token),
            )
            return {"sessionToken": token, "mode": "inherit", "revision": 1}

    @staticmethod
    def get_chat_session(db, cid, token):
        if not isinstance(token, str):
            return None
        row = db.execute(
            "SELECT chat_path, token, mode, revision FROM chat_sessions WHERE cid=? AND token=?", (cid, token)
        ).fetchone()
        if not row:
            return None
        return {"path": row["chat_path"], "token": row["token"], "mode": row["mode"], "revision": row["revision"]}

    def check_chat_ticket(self, cid, token):
        with self.tx() as db:
            if token is None and not db.execute("SELECT 1 FROM chat_sessions WHERE cid=? LIMIT 1", (cid,)).fetchone():
                return None
            if session := self.get_chat_session(db, cid, token):
                return session
        raise PermissionError("会话凭证缺少或无效，本次工具未执行。请在当前聊天点「填入凭证」，亲自发送后再重试。")

    def set_chat_mode(self, instance, cid, path, mode):
        if not isinstance(cid, str) or not isinstance(path, str) or mode not in SESSION_MODES:
            raise Problem("invalid_request", "无效的会话权限参数。")
        with self.tx() as db:
            if not db.execute("SELECT 1 FROM current_links WHERE instance=? AND cid=?", (instance, cid)).fetchone():
                raise Problem("not_found", "连接已失效，请重新选择连接。")
            row = db.execute(
                "UPDATE chat_sessions SET mode=?, revision=revision+1 WHERE cid=? AND chat_path=? "
                "RETURNING token, mode, revision",
                (mode, cid, path),
            ).fetchone()
            if not row:
                raise Problem("not_found", "当前会话尚未登记凭证，请先点「填入凭证」。")
            token = row["token"]
            for apr in db.execute(
                "SELECT * FROM approvals WHERE cid=? AND status IN ('pending','approved')", (cid,)
            ).fetchall():
                try:
                    snap = json.loads(apr["snapshot"]) if apr["snapshot"] else None
                except ValueError:
                    snap = None
                if isinstance(snap, dict) and isinstance(snap.get("session"), dict) and snap["session"].get("token") == token:
                    self.finish(db, apr, "stale", "会话权限已更新，请重新发起请求。")
            return {"cid": cid, "path": path, "mode": row["mode"], "revision": row["revision"]}

    def list_chat_sessions(self, instance):
        with self.tx() as db:
            rows = db.execute(
                "SELECT cid, chat_path, mode, revision FROM chat_sessions "
                "WHERE cid IN (SELECT cid FROM current_links WHERE instance=?) "
                "AND chat_path NOT LIKE 'draft:%' ORDER BY rowid DESC LIMIT 50",
                (instance,),
            ).fetchall()
            return [
                {"cid": r["cid"], "path": r["chat_path"], "mode": r["mode"], "revision": r["revision"]}
                for r in rows
            ]

    def register_catalog(self, instance, config, links):
        with self.tx() as db:
            # A previous server could have exited during an invocation.
            db.execute("DELETE FROM active_tool_calls WHERE instance=?", (instance,))
            db.execute("DELETE FROM local_job_controls WHERE instance=?", (instance,))
            db.execute("DELETE FROM current_links WHERE instance<>?", (instance,))
            for row in db.execute(
                "SELECT * FROM approvals WHERE instance<>? AND status IN ('pending','approved')",
                (instance,),
            ).fetchall():
                self.finish(db, row, "stale", "连接地址已变，请在新连接下重新发起请求。")
            previous = db.execute("SELECT data FROM catalogs WHERE instance=?", (instance,)).fetchone()
            if previous:
                old = json.loads(previous["data"])
                if old.get("plugins", []) != config.get("plugins", []):
                    self.reset_plugin_grants(db, links)
                for project, spec in old["projects"].items():
                    if spec != config["projects"].get(project):
                        for cid in links:
                            policy = {key: "deny" for key in KEYS}
                            policy.update(connectionId=cid, tasks={}, plugins={})
                            db.execute(
                                "UPDATE policies SET revision=revision+1,data=? WHERE cid=? AND project=?",
                                (json.dumps(policy), cid, project),
                            )
                        rows = db.execute(
                            "SELECT * FROM approvals WHERE instance=? AND project=? AND status IN ('pending','approved')",
                            (instance, project),
                        ).fetchall()
                        for row in rows:
                            self.finish(db, row, "stale", "项目路径或任务配置已更新。")
            db.execute("INSERT OR REPLACE INTO catalogs VALUES (?,?)", (instance, json.dumps(config)))

    def reset_plugin_grants(self, db, links):
        for cid in links:
            for row in db.execute("SELECT * FROM policies WHERE cid=?", (cid,)).fetchall():
                policy = json.loads(row["data"])
                if policy.get("plugins"):
                    policy["plugins"] = {}
                    db.execute(
                        "UPDATE policies SET revision=revision+1,data=? WHERE cid=? AND project=?",
                        (json.dumps(policy), cid, row["project"]),
                    )
                    self.stale_approvals(db, cid, row["project"])

    def catalog(self, instance):
        with self.tx() as db:
            row = db.execute("SELECT data FROM catalogs WHERE instance=?", (instance,)).fetchone()
        if not row:
            raise Problem("unavailable", "无法读取正在运行的服务的项目清单。")
        return json.loads(row[0])

    def sync_links(self, instance, links):
        with self.tx() as db:
            db.execute("DELETE FROM current_links WHERE instance=?", (instance,))
            db.executemany("INSERT OR REPLACE INTO connections VALUES (?,?)", links.items())
            db.executemany("INSERT INTO current_links VALUES (?,?)", ((instance, cid) for cid in links))

    @staticmethod
    def policy(db, cid, project):
        row = db.execute(
            "SELECT revision,data FROM policies WHERE cid=? AND project=?", (cid, project)
        ).fetchone()
        return (row[0], json.loads(row[1])) if row else (0, {})

    def save(self, project, policy, revision, projects, plugins, *, commands=False):
        if not isinstance(project, str) or project not in projects or not isinstance(policy, dict):
            raise Problem("invalid_policy", "Unknown project or invalid policy.")
        tasks = policy.get("tasks")
        plugin_modes = policy.get("plugins")
        required = KEYS | {"tasks", "plugins", "connectionId"}
        allowed = required | ({"command", "commandAllowPrefixes"} if commands else set())
        if (
            not required <= set(policy) <= allowed
            or type(revision) is not int
            or not isinstance(policy["connectionId"], str)
            or any(policy[k] not in MODES for k in KEYS)
            or ("command" in policy and policy["command"] not in MODES)
            or ("commandAllowPrefixes" in policy and not valid_prefixes(policy["commandAllowPrefixes"]))
            or not isinstance(tasks, dict)
            or set(tasks) - set(projects[project]["tasks"])
            or any(v not in MODES for v in tasks.values())
            or not isinstance(plugin_modes, dict)
            or set(plugin_modes) - plugins
            or any(v not in MODES for v in plugin_modes.values())
        ):
            raise Problem("invalid_policy", "Invalid permission names, modes or revision.")
        cid = policy["connectionId"]
        with self.tx() as db:
            if not db.execute("SELECT 1 FROM current_links WHERE cid=?", (cid,)).fetchone():
                raise Problem("unknown_connection", "Unknown connection.")
            saved_revision, previous = self.policy(db, cid, project)
            if saved_revision != revision:
                raise Problem("revision_conflict", "权限已被修改，请刷新后再保存。")
            policy = dict(policy)
            if commands:
                policy.setdefault("command", previous.get("command", "ask"))
                policy.setdefault("commandAllowPrefixes", previous.get("commandAllowPrefixes", []))
            db.execute(
                "INSERT OR REPLACE INTO policies VALUES (?,?,?,?)",
                (cid, project, revision + 1, json.dumps(policy)),
            )
            self.event(
                db,
                None,
                cid,
                project,
                "policy.save",
                "succeeded",
                f"已保存项目权限，版本 {revision + 1}。",
            )
            self.stale_approvals(db, cid, project)
        return {"projectId": project, "policy": policy, "revision": revision + 1}

    def stale_approvals(self, db, cid, project, keep=None):
        for row in db.execute(
            """SELECT * FROM approvals
            WHERE cid=? AND project=? AND status IN ('pending','approved') AND id IS NOT ?""",
            (cid, project, keep),
        ).fetchall():
            self.finish(db, row, "stale", "项目权限已更新，请重新发起请求。")

    def event(self, db, aid, cid, project, action, status, summary, log=None, *, session_path=None):
        db.execute(
            "INSERT INTO activity(aid,cid,project,action,status,created,summary,log) VALUES (?,?,?,?,?,?,?,?)",
            (aid, cid, project, action, status, time.time(), summary, log),
        )
        # Same transaction as the audit row: either both are written or neither is.
        hooks.record(
            db, self.path.parent, aid, cid, project, action, status, summary, log,
            session_path=session_path,
        )

    def finish(self, db, row, status, summary, result=None, log=None):
        db.execute(
            "UPDATE approvals SET status=?,result=?,args=NULL,snapshot=NULL WHERE id=?",
            (status, result, row["id"]),
        )
        self.event(db, row["id"], row["cid"], row["project"], row["action"], status, summary, log)

    def expire(self, db):
        for row in db.execute(
            "SELECT * FROM approvals WHERE expires<=? AND status IN ('pending','approved')",
            (time.time(),),
        ).fetchall():
            self.finish(db, row, "expired", "审批已过期。")

    def enqueue(
        self, db, instance, cid, project, action, targets, impact, diff, args, signature, revision,
        *, session_path=None,
    ):
        self.expire(db)
        if (
            db.execute(
                "SELECT count(*) FROM approvals WHERE status IN ('pending','approved','running')"
            ).fetchone()[0]
            >= 64
        ):
            raise Problem("queue_full", "审批队列已满。")
        aid, now = uuid.uuid4().hex, time.time()
        db.execute(
            """INSERT INTO approvals
            (id,instance,cid,project,action,targets,impact,diff,args,snapshot,revision,
             created,expires,status,session_path) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                aid,
                instance,
                cid,
                project,
                action,
                json.dumps(targets),
                impact,
                diff,
                json.dumps(args),
                json.dumps(signature),
                revision,
                now,
                now + TTL,
                "pending",
                session_path,
            ),
        )
        self.event(db, aid, cid, project, action, "pending", impact)
        return aid

    @staticmethod
    def item(row):
        item = {
            "id": row["id"],
            "connectionId": row["cid"],
            "source": row["label"],
            "action": row["action"],
            "projectId": row["project"],
            "targets": json.loads(row["targets"]),
            "diff": row["diff"],
            "impact": row["impact"],
            "createdAt": stamp(row["created"]),
            "expiresAt": stamp(row["expires"]),
            "status": "running" if row["status"] == "approved" else row["status"],
        }
        if row["action"] == "run_command" and row["args"]:
            args = json.loads(row["args"])
            item.update(command_approval(args["command"], item["targets"][0]))
            if row["reply_notice"]:
                item["impact"] += " · " + row["reply_notice"]
        return item

    def decide(self, aid, decision, cid=None, *, instance=None):
        state = {
            "allow_once": "approved",
            "allow_similar": "approved",
            "allow_all": "approved",
            "deny": "denied",
            "cancel": "cancelled",
        }.get(decision)
        if not state or (cid is not None and decision != "cancel"):
            raise Problem("invalid_decision", "Unknown decision.")
        with self.tx() as db:
            self.expire(db)
            query = "SELECT a.*,json_extract(a.snapshot,'$.replyNotice') AS reply_notice,c.label FROM approvals a JOIN connections c ON c.id=a.cid WHERE a.id=?"
            row = db.execute(query, (aid,)).fetchone()
            if not row or (cid is not None and row["cid"] != cid) or (
                instance is not None and row["instance"] != instance
            ):
                raise Problem("not_found", "Unknown approval.")
            if row["status"] != "pending" and not (
                state == "cancelled" and row["status"] == "approved"
            ):
                raise Problem("already_decided", "审批已处理或过期。")
            if decision in ("allow_all", "allow_similar"):
                self.allow_all(db, row, instance, decision)
            elif state == "approved":
                # Keep args/snapshot: run_approved() re-validates the policy against
                # the stored snapshot before executing. finish() clears them later.
                db.execute("UPDATE approvals SET status=? WHERE id=?", (state, aid))
                self.event(
                    db, aid, row["cid"], row["project"], row["action"], "approved",
                    "已批准（仅本次）。",
                )
            else:
                self.finish(db, row, state, "请求已拒绝。" if state == "denied" else "请求已取消。")
            return self.item(db.execute(query, (aid,)).fetchone())

    def allow_all(self, db, row, instance, decision="allow_all"):
        aid, cid, project = row["id"], row["cid"], row["project"]
        if row["instance"] != instance or not db.execute(
            "SELECT 1 FROM current_links WHERE instance=? AND cid=?", (instance, cid)
        ).fetchone():
            raise Problem("unknown_connection", "此审批的连接已不可用。")

        revision, policy = self.policy(db, cid, project)
        if revision != row["revision"]:
            raise Problem("revision_conflict", "项目权限已更新，请重新发起请求。")

        snapshot = json.loads(row["snapshot"])
        if not isinstance(snapshot, dict) or not snapshot.get("permissions"):
            raise Problem(
                "approval_refresh_required",
                "此审批由旧版本创建。可允许一次，或重新发起后再选择允许全部。",
            )

        changed = []
        if row["action"] == "run_command":
            command = json.loads(row["args"])["command"]
            policy = {
                **dict.fromkeys(KEYS, "deny"), "connectionId": cid, "tasks": {},
                "plugins": {}, "command": "ask", "commandAllowPrefixes": [], **policy,
            }
            if policy["command"] != "ask":
                raise Problem("revision_conflict", "命令行权限已变化，请重新发起请求。")
            if decision == "allow_similar":
                prefix = command_prefix(command)
                prefixes = policy["commandAllowPrefixes"]
                if prefix is None or prefix in prefixes or len(prefixes) >= 64:
                    raise Problem("invalid_decision", "此命令不能加入同类放行。")
                policy["commandAllowPrefixes"] = [*prefixes, prefix]
                changed.append("同类命令 " + prefix)
            else:
                policy["command"] = "allow"
                changed.append("所有命令")
        elif decision == "allow_similar":
            raise Problem("invalid_decision", "同类放行只适用于简单命令。")
        else:
            for permission in dict.fromkeys(snapshot["permissions"]):
                if permission.startswith("task:"):
                    modes, key = policy["tasks"], permission[5:]
                elif permission.startswith("plugin:"):
                    modes, key = policy["plugins"], permission[7:]
                elif permission in KEYS:
                    modes, key = policy, permission
                else:
                    raise Problem("invalid_policy", "此审批包含未知权限。")
                mode = modes.get(key)
                if mode == "allow":
                    continue
                if mode != "ask":
                    raise Problem("revision_conflict", "此操作所需权限已变化，请重新发起请求。")
                modes[key] = "allow"
                changed.append(permission)
            if not changed:
                raise Problem("revision_conflict", "这些权限已更新，请重新发起请求。")

        revision += 1
        snapshot["decision"] = decision
        db.execute(
            "INSERT OR REPLACE INTO policies VALUES (?,?,?,?)",
            (cid, project, revision, json.dumps(policy)),
        )
        db.execute(
            "UPDATE approvals SET status='approved',revision=?,snapshot=? WHERE id=?",
            (revision, json.dumps(snapshot), aid),
        )
        self.event(
            db, aid, cid, project, "policy.save", "succeeded",
            f"已将 {', '.join(changed)} 设为允许，版本 {revision}。",
        )
        # The approval itself must also be reported as decided, otherwise an
        # external workbench keeps showing it as pending (review feedback 1).
        self.event(
            db, aid, cid, project, row["action"], "approved",
            "已允许全部并更新项目策略。" if decision == "allow_all" else "已加入同类放行。",
        )
        self.stale_approvals(db, cid, project, keep=aid)

    @staticmethod
    def start_tool_call(db, instance, project, action, summary=None):
        call_id = uuid.uuid4().hex
        db.execute(
            "INSERT INTO active_tool_calls(instance,id,project,action,started,summary) VALUES (?,?,?,?,?,?)",
            (instance, call_id, project, action, time.time(), summary),
        )
        return call_id

    def bind_local_job(self, instance, call_id, approval_id, cid, *, session_path=None):
        with self.tx() as db:
            db.execute(
                "INSERT INTO local_job_controls(instance,id,approval_id,cid,session_path) VALUES (?,?,?,?,?)",
                (instance, call_id, approval_id, cid, session_path),
            )

    def requested_stops(self, instance):
        with closing(sqlite3.connect(self.path)) as db:
            return {row[0] for row in db.execute(
                "SELECT id FROM local_job_controls WHERE instance=? AND requested=1 AND outcome IS NULL",
                (instance,),
            )}

    def stop_call(self, instance, call_id):
        if not isinstance(call_id, str) or len(call_id) != 32:
            raise Problem("invalid_request", "Invalid call ID.")
        with self.tx() as db:
            # Keep completed acknowledgements briefly for concurrent native callers.
            db.execute("DELETE FROM local_job_controls WHERE finished<?",
                       (time.time() - 60,))
            changed = db.execute(
                "UPDATE local_job_controls SET requested=1 WHERE instance=? AND id=? AND outcome IS NULL",
                (instance, call_id),
            ).rowcount
            if not changed:
                raise Problem("not_found", "This call is no longer stoppable.")
        deadline = time.monotonic() + 8
        with closing(sqlite3.connect(self.path)) as db:
            while time.monotonic() < deadline:
                row = db.execute("SELECT outcome FROM local_job_controls WHERE instance=? AND id=?",
                                 (instance, call_id)).fetchone()
                if row is None or row[0] is not None:
                    if row and row[0] == "interrupted":
                        return {"id": call_id, "stopped": True, "status": "interrupted"}
                    raise Problem("already_finished", "The job has already finished.")
                time.sleep(.04)
        raise Problem("stop_pending", "Stop requested; refresh to see the final state.")

    def finish_tool_call(self, instance, call_id, status, *, background=False):
        with self.tx() as db:
            row = db.execute(
                "SELECT project,action,summary FROM active_tool_calls WHERE instance=? AND id=?",
                (instance, call_id),
            ).fetchone()
            if row is not None:
                if background:
                    job = db.execute(
                        "SELECT approval_id,cid,session_path FROM local_job_controls WHERE instance=? AND id=?",
                        (instance, call_id),
                    ).fetchone()
                    if job:
                        if job["approval_id"] and status == "interrupted":
                            # The earlier success receipt only returned a background job ID.
                            db.execute("UPDATE approvals SET status=?,result=NULL WHERE id=? AND status='succeeded'",
                                       (status, job["approval_id"]))
                        self.event(db, job["approval_id"], job["cid"], row["project"], row["action"],
                                   status, f"{row['action']} · {status}", session_path=job["session_path"])
                db.execute("DELETE FROM active_tool_calls WHERE instance=? AND id=?", (instance, call_id))
                db.execute("DELETE FROM local_job_controls WHERE instance=? AND id=? AND requested=0",
                           (instance, call_id))
                db.execute("UPDATE local_job_controls SET outcome=?,finished=? WHERE instance=? AND id=?",
                           (status, time.time(), instance, call_id))
                db.execute(
                    "INSERT OR REPLACE INTO last_tool_calls(instance,id,project,action,status,finished,summary) VALUES (?,?,?,?,?,?,?)",
                    (instance, call_id, row["project"], row["action"], status, time.time(), row["summary"]),
                )

    def dashboard(self, instance):
        with self.tx() as db:
            self.expire(db)
            last = db.execute("SELECT * FROM last_tool_calls WHERE instance=?", (instance,)).fetchone()
            return {
                "activeCalls": [
                    {
                        "id": row["id"], "action": row["action"], "projectId": row["project"],
                        "startedAt": stamp(row["started"]),
                        **({"summary": row["summary"]} if row["summary"] else {}),
                        **({"stoppable": True} if row["stoppable"] else {}),
                        **({"approvalId": row["approval_id"]} if row["approval_id"] else {}),
                    }
                    for row in db.execute(
                        "SELECT a.*, j.id IS NOT NULL AS stoppable, j.approval_id FROM active_tool_calls a "
                        "LEFT JOIN local_job_controls j USING(instance,id) WHERE a.instance=? ORDER BY a.started DESC,a.id",
                        (instance,),
                    )
                ],
                "lastToolCall": {
                    "id": last["id"], "action": last["action"], "projectId": last["project"],
                    "status": last["status"], "createdAt": stamp(last["finished"]),
                    **({"summary": last["summary"]} if last["summary"] else {}),
                } if last is not None else None,
                "connections": [
                    dict(r)
                    for r in db.execute(
                        "SELECT * FROM connections WHERE id IN (SELECT cid FROM current_links) ORDER BY label,id"
                    )
                ],
                "policies": [
                    {
                        "projectId": r["project"],
                        "policy": json.loads(r["data"]),
                        "revision": r["revision"],
                    }
                    for r in db.execute(
                        "SELECT * FROM policies WHERE cid IN (SELECT cid FROM current_links)"
                    )
                ],
                "pendingCount": db.execute(
                    "SELECT count(*) FROM approvals WHERE status='pending'"
                ).fetchone()[0],
            }

    def approvals(self, cursor=None):
        bound = self.cursor_bound(cursor)
        items, size, last = [], 0, None
        with self.tx() as db:
            self.expire(db)
            rows = db.execute(
                """WITH recent AS (
                SELECT rowid AS seq,id,cid,project,action,targets,diff,impact,created,expires,status,
                       json_extract(snapshot,'$.replyNotice') AS reply_notice,
                       CASE WHEN action='run_command' THEN args END AS args FROM approvals
                ORDER BY (status IN ('pending','approved','running')) DESC,created DESC LIMIT 80)
                SELECT r.*,c.label FROM recent r JOIN connections c ON c.id=r.cid
                WHERE r.seq<? ORDER BY r.seq DESC""",
                (bound,),
            )
            for row in rows:
                item = self.item(row)
                size += len(json.dumps(item))
                if size > 800_000 and items:
                    return {"items": items, "nextCursor": last}
                items.append(item)
                last = str(row["seq"])
        return {"items": items, "nextCursor": None}

    @staticmethod
    def cursor_bound(cursor):
        if cursor is not None and (
            not isinstance(cursor, str)
            or not cursor.isascii()
            or not cursor.isdigit()
            or len(cursor) > 18
        ):
            raise Problem("invalid_cursor", "Invalid cursor.")
        return int(cursor) if cursor else 2**63 - 1

    def activity(self, cursor):
        bound = self.cursor_bound(cursor)
        with self.tx() as db:
            rows = db.execute(
                """SELECT a.*,c.label FROM activity a JOIN connections c ON c.id=a.cid
                WHERE seq<? ORDER BY seq DESC LIMIT 31""",
                (bound,),
            ).fetchall()
        return {
            "items": [
                {
                    "id": str(r["seq"]),
                    "approvalId": r["aid"],
                    "connectionId": r["cid"],
                    "source": r["label"],
                    "projectId": r["project"],
                    "action": r["action"],
                    "status": r["status"],
                    "createdAt": stamp(r["created"]),
                    "summary": r["summary"],
                    "log": r["log"],
                }
                for r in rows[:30]
            ],
            "nextCursor": str(rows[29]["seq"]) if len(rows) > 30 else None,
        }
