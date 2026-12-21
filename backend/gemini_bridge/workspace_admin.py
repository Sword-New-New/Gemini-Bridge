"""Private native-host channel for adding workspace directories while MCP is running."""
import asyncio
from contextlib import asynccontextmanager
import hashlib
import json
import logging
from pathlib import Path
import re
import secrets
import socket
import subprocess

from .i18n import t
from .path_reveal import RevealError, resolve_target
from .settings import drive_roots_allowed, drive_roots_override, is_drive_root

LIMIT = 8192
NAME = re.compile(r"[\w-]{1,64}")
_INVALID_NAME_CHARS = re.compile(r"[^\w-]+")
_PROJECT_TABLES = (
    "chat_sessions",
    "policies",
    "approvals",
    "activity",
    "active_tool_calls",
    "last_tool_calls",
    "handles",
    "window_captures",
    "progress_updates",
)


def _sanitize_segment(raw: str) -> str:
    return _INVALID_NAME_CHARS.sub("-", raw).strip("-")


def derive_workspace_name(root: Path, existing_names=()) -> str:
    """Derive a readable workspace name from its filesystem path without random hashes."""
    taken = set(existing_names)
    if root == Path(root.anchor):
        base_parts = [f"{root.drive[0].upper()}盘" if root.drive else "root"]
    else:
        rel_parts = list(root.parts[1:] if root.anchor else root.parts)
        cleaned = [_sanitize_segment(part) for part in rel_parts]
        cleaned = [part for part in cleaned if part]
        if not cleaned:
            base_parts = [f"{root.drive[0].upper()}盘" if root.drive else "project"]
        else:
            base_parts = cleaned
            if root.drive:
                base_parts = [f"{root.drive[0].upper()}盘", *base_parts]

    # Try shortest suffix first (leaf folder name), then prepend parents on collision.
    for depth in range(1, len(base_parts) + 1):
        candidate = "-".join(base_parts[-depth:])[:64].strip("-")
        if candidate and NAME.fullmatch(candidate) and candidate not in taken:
            return candidate

    stem = base_parts[-1][:56].strip("-") or "project"
    idx = 2
    while True:
        suffix = f"-{idx}"
        candidate = f"{stem[: 64 - len(suffix)]}{suffix}".strip("-")
        if NAME.fullmatch(candidate) and candidate not in taken:
            return candidate
        idx += 1


def rename_workspace_records(store, db, old_id, new_id):
    """Migrate persisted SQLite records when a registered workspace is renamed."""
    for table in _PROJECT_TABLES:
        db.execute(f"UPDATE {table} SET project=? WHERE project=?", (new_id, old_id))
log = logging.getLogger(__name__)


class WorkspaceError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def workspace_root(value, guard, protected, *, directory=None):
    if not isinstance(value, str) or not Path(value).is_absolute() or "\0" in value or len(value) > 4096:
        raise WorkspaceError("invalid_path", t("workspace.absolute_path", directory=directory))
    try:
        root = guard(value)
        if root.is_dir():
            return root
    except WorkspaceError:
        raise
    except (OSError, ValueError, RuntimeError):
        pass
    raise WorkspaceError("invalid_path", t("workspace.unsuitable_directory", directory=directory))


def workspace_name(root):
    if is_drive_root(root):
        return "drive-" + root.drive[0].upper() if root.drive else "root"
    return re.sub(r"[^a-zA-Z0-9_-]+", "-", root.name).strip("-")


def registered_workspace(root, entries, guard, *, directory, replacing=None):
    """Return an exact registration; reject a second owner for a linked checkout."""
    roots = {guard(spec["root"]): name for name, spec in entries.items() if name != replacing}
    if root in roots:
        return roots[root]
    # Every checkout (including one with a .git file) lists the entire worktree
    # group. Do not ask Git about plain subdirectories: it would find a parent repo.
    if roots and (root / ".git").exists():
        from .project_registry import git_checkouts
        try:
            checkouts = git_checkouts(root, guard)
        except (OSError, subprocess.SubprocessError) as exc:
            raise WorkspaceError("invalid_path", t("workspace.unsuitable_directory", directory=directory)) from exc
        for checkout in checkouts:
            if checkout in roots:
                message = t("desktop.workspace_overlap", directory=directory, name=roots[checkout])
                raise WorkspaceError("project_conflict", message)
    return None


def revoke_workspace_access(store, db, project_id):
    rows = db.execute(
        "SELECT * FROM approvals WHERE project=? AND status IN ('pending','approved')", (project_id,)
    ).fetchall()
    if rows:
        reason = t("workspace.access_revoked", directory=Path(store.path).parent)
        for row in rows:
            store.finish(db, row, "stale", reason)
    db.execute("DELETE FROM policies WHERE project=?", (project_id,))
    db.execute(
        "UPDATE chat_sessions SET project=NULL, revision=revision+1 WHERE project=?",
        (project_id,),
    )


def native_add(catalog, request, *, directory=None):
    message = {k: request[k] for k in ("path", "name", "makeDefault") if k in request}
    return native_workspace_request(catalog, message, directory=directory)


def native_remove(catalog, request, *, directory=None):
    message = {"op": "projects.remove", "projectId": request["projectId"]}
    return native_workspace_request(catalog, message, directory=directory)


def native_rename(catalog, request, *, directory=None):
    message = {"op": "projects.rename", "projectId": request["projectId"], "newName": request["newName"]}
    return native_workspace_request(catalog, message, directory=directory)


def native_workspace_request(catalog, message, *, directory=None):
    endpoint = catalog.get("workspaceEndpoint")
    if not endpoint:
        raise WorkspaceError("unavailable", t("workspace.update_helper", directory=directory))
    message["key"] = endpoint["key"]
    with socket.create_connection(("127.0.0.1", endpoint["port"]), timeout=8) as sock:
        sock.sendall(json.dumps(message, ensure_ascii=False).encode() + b"\n")
        with sock.makefile("rb") as stream:
            try:
                reply = json.loads(stream.readline(LIMIT + 1))
            except (ValueError, UnicodeError):
                raise WorkspaceError("unavailable", t("workspace.connection_changed", directory=directory)) from None
    if "error" in reply:
        raise WorkspaceError(**reply["error"])
    return reply["data"]


class WorkspaceAdmin:
    def __init__(self, projects, store, instance, registry, write_json, *, overlay=None, on_default=None, account_access=None,
                 file_cards=None):
        self.projects = projects
        self.store = store
        self.directory = Path(store.path).parent
        self.instance = instance
        self.registry = registry
        self.overlay = overlay
        self.write_json = write_json
        self.on_default = on_default
        self.account_access = account_access
        self.file_cards = file_cards
        self.key = secrets.token_hex(32)
        self.lock = asyncio.Lock()
        self.running = False

    def _update_catalog(self, db, **changes):
        row = db.execute("SELECT data FROM catalogs WHERE instance=?", (self.instance,)).fetchone()
        catalog = json.loads(row[0])
        catalog.update(changes)
        db.execute("UPDATE catalogs SET data=? WHERE instance=?", (json.dumps(catalog), self.instance))

    @asynccontextmanager
    async def listen(self):
        server = await asyncio.start_server(self._handle, "127.0.0.1", 0, limit=LIMIT + 256)
        async with server:
            # A browser-launched native host need not inherit the service's environment.
            endpoint = {"port": server.sockets[0].getsockname()[1], "key": self.key,
                        "driveRootsOverride": drive_roots_override()}
            with self.store.tx() as db:
                self._update_catalog(db, workspaceEndpoint=endpoint, revealSupported=True,
                                     fileCardsSupported=self.file_cards is not None)
            self.running = True
            try:
                yield
            finally:
                self.running = False
                server.close()
                async with self.lock:
                    with self.store.tx() as db:
                        self._update_catalog(db, workspaceEndpoint=None, revealSupported=False,
                                             fileCardsSupported=False)

    async def _handle(self, reader, writer):
        try:
            try:
                async with asyncio.timeout(5):
                    request = json.loads(await reader.readline())
                if not isinstance(request, dict) or not isinstance(request.get("key"), str):
                    return
                if not secrets.compare_digest(request.pop("key").encode(), self.key.encode()):
                    return
                action = request.pop("op", "projects.add")
                if action == "path.reveal":
                    fields, required_key = {"path", "projectId"}, "path"
                elif action == "fileCards.resolve":
                    fields, required_key = {"fileRef", "chatPath"}, "fileRef"
                elif action == "projects.remove":
                    fields, required_key = {"projectId"}, "projectId"
                elif action == "projects.rename":
                    fields, required_key = {"projectId", "newName"}, "projectId"
                elif action == "projects.add":
                    fields, required_key = {"path", "name", "makeDefault"}, "path"
                else:
                    raise WorkspaceError("invalid_request", t("workspace.invalid_request", directory=self.directory))
                if required_key not in request or set(request) - fields:
                    raise WorkspaceError("invalid_request", t("workspace.invalid_request", directory=self.directory))
                async with self.lock:
                    if not self.running:
                        raise WorkspaceError("unavailable", t("workspace.shutting_down", directory=self.directory))
                    if action == "path.reveal":
                        data = await asyncio.to_thread(self.resolve_reveal, request)
                    elif action == "fileCards.resolve":
                        data = await asyncio.to_thread(self.resolve_file_card, request)
                    elif action == "projects.remove":
                        data = await asyncio.to_thread(self.remove, request["projectId"])
                    elif action == "projects.rename":
                        data = await asyncio.to_thread(self.rename, request["projectId"], request["newName"])
                    else:
                        data = await asyncio.to_thread(self.add, request["path"], request.get("name", ""),
                                                       request.get("makeDefault", False))
                result = {"data": data}
            except (WorkspaceError, RevealError) as exc:
                result = {"error": {"code": exc.code, "message": str(exc)}}
            except (ValueError, TimeoutError, ConnectionError):
                return
            except Exception:
                log.exception("Workspace registration failed")
                message = t("workspace.save_failed", directory=self.directory)
                result = {"error": {"code": "unavailable", "message": message}}
            writer.write(json.dumps(result, ensure_ascii=False).encode() + b"\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    def resolve_reveal(self, request):
        account_access = self.account_access is not None and self.account_access()
        return resolve_target(request["path"], request.get("projectId"), self.projects,
                              account_access=account_access, directory=self.directory)

    def resolve_file_card(self, request):
        path = self.file_cards.path_for(request["fileRef"], request.get("chatPath")) if self.file_cards else None
        if path is None:
            raise RevealError("not_found", t("reveal.not_found", directory=self.directory))
        target = self.resolve_reveal({"path": path})
        if target["path"] != path:
            raise RevealError("invalid_path", t("reveal.path_changed", directory=self.directory))
        return target

    def _persist_projects(self, current, entries, default, *, on_tx=None, remove_base_check=None):
        updated = dict(current, projects=entries, default=default)
        disk = json.loads(self.registry.read_text(encoding="utf-8"))
        if remove_base_check and self.overlay is not None and remove_base_check in disk["projects"]:
            raise WorkspaceError("project_conflict", t("workspace.base_workspace", directory=self.directory))
        target = self.registry
        output = updated
        if self.overlay is not None:
            target = self.overlay
            extra = json.loads(target.read_text(encoding="utf-8")) if target.exists() else {}
            output = dict(extra, projects={k: v for k, v in entries.items() if k not in disk["projects"]},
                          default=default)
            disk = dict(disk, projects=disk["projects"] | extra.get("projects", {}),
                        default=extra.get("default") or disk["default"])
        if disk != current and disk != updated:
            raise WorkspaceError("project_conflict", t("workspace.config_changed", directory=self.directory))
        if disk != updated:
            self.write_json(target, output)
        with self.store.tx() as db:
            self._update_catalog(db, projects=entries, default=default)
            if on_tx:
                on_tx(db)
        self.projects.config = updated

    def add(self, path, name="", make_default=False):
        if type(make_default) is not bool:
            raise WorkspaceError("invalid_request", t("workspace.default_boolean", directory=self.directory))
        if not isinstance(name, str) or (name and not NAME.fullmatch(name)):
            raise WorkspaceError("invalid_name", t("workspace.id_format", directory=self.directory))
        root = workspace_root(path, self.projects.guard, self.projects.protected, directory=self.directory)
        current = self.projects.config
        entries = dict(current["projects"])
        existing = registered_workspace(root, entries, self.projects.guard, directory=self.directory)
        if existing:
            name = existing
        else:
            name = name or derive_workspace_name(root, entries)
            if len(entries) >= 64 or name in entries:
                raise WorkspaceError("project_conflict", t("workspace.id_conflict", directory=self.directory))
            entries[name] = {"root": str(root), "instructions": [], "tasks": {}}
        default = name if make_default or current["default"] is None else current["default"]

        def on_tx(db):
            if not existing:
                revoke_workspace_access(self.store, db, name)
            if make_default and self.on_default:
                self.on_default(db, name)

        self._persist_projects(current, entries, default, on_tx=on_tx)
        return {"id": name, "path": str(root), "tasks": list(entries[name]["tasks"]), "isDefault": name == default}

    def remove(self, project_id):
        """从已登记工作区列表中移除指定项目（不删除磁盘上的任何真实目录与文件）。"""
        if not isinstance(project_id, str) or not NAME.fullmatch(project_id):
            raise WorkspaceError("invalid_name", t("workspace.invalid_id", directory=self.directory))
        current = self.projects.config
        entries = dict(current["projects"])
        if project_id not in entries:
            message = t("workspace.not_found", directory=self.directory, project_id=project_id)
            raise WorkspaceError("not_found", message)
        del entries[project_id]
        default = next(iter(entries), None) if current.get("default") == project_id else current.get("default")

        def on_tx(db):
            revoke_workspace_access(self.store, db, project_id)

        self._persist_projects(current, entries, default, on_tx=on_tx, remove_base_check=project_id)
        return {"removedId": project_id, "defaultProjectId": default, "projectsCount": len(entries)}

    def rename(self, project_id, new_name):
        """重命名已登记工作区，并同步迁移对应权限与历史记录。"""
        if not isinstance(project_id, str) or not NAME.fullmatch(project_id):
            raise WorkspaceError("invalid_name", t("workspace.invalid_id", directory=self.directory))
        if not isinstance(new_name, str) or not NAME.fullmatch(new_name):
            raise WorkspaceError("invalid_name", t("workspace.id_format", directory=self.directory))
        current = self.projects.config
        entries = dict(current["projects"])
        if project_id not in entries:
            raise WorkspaceError("not_found", t("workspace.not_found", directory=self.directory, project_id=project_id))
        if new_name == project_id:
            default = current.get("default")
            return {
                "oldId": project_id,
                "id": new_name,
                "path": entries[project_id]["root"],
                "defaultProjectId": default,
                "isDefault": project_id == default,
            }
        if new_name in entries:
            raise WorkspaceError("project_conflict", t("workspace.id_conflict", directory=self.directory))
        rebuilt = {(new_name if k == project_id else k): v for k, v in entries.items()}
        default = new_name if current.get("default") == project_id else current.get("default")

        def on_tx(db):
            rename_workspace_records(self.store, db, project_id, new_name)

        self._persist_projects(current, rebuilt, default, on_tx=on_tx)
        return {
            "oldId": project_id,
            "id": new_name,
            "path": rebuilt[new_name]["root"],
            "defaultProjectId": default,
            "isDefault": new_name == default,
        }
