# Gemini Bridge (`custom/v0.3.0` Fork)

**English** | [简体中文](README.zh-CN.md)

This branch is a personal fork built on top of upstream [Sword-New-New/Gemini-Bridge](https://github.com/Sword-New-New/Gemini-Bridge) `v0.3.0` (`84b7314`). It focuses on **live progress visualization**, **read-only multi-machine progress sync (Laptop + Workstation)**, **Windows / CJK path ergonomics**, and **reliability / security fixes**.

## What Changed in This Fork

### 1. Inline Progress Cards Replacing Native Thoughts (Browser Extension · `1396812`)
- Replaces native Gemini thought steps / thinking blocks with inline progress cards inside the web UI (`extension/src/bridge_overlay.js`, `extension/src/content_boot.js`).
- Browser extension only: the desktop companion renders inside an isolated transparent WebView2 overlay above the Gemini Electron window and cannot access or mutate its internal DOM.

### 2. Floating Live Progress Dock (Desktop App · `fd185f3`, `1c814be`)
- Files: `extension/src/bridge_overlay.js`, `extension/src/desktop_drawer.js`, `backend/gemini_bridge/desktop_toolbar.py`.
- **Dual-region window clipping & dragging**: Clips both the toolbar capsule and the progress dock card via `SetWindowRgn` with click-through outside active regions. Both states can be dragged freely, clamped to the window bounds, anchored left/right, and reset by double-clicking the header.
- **Interaction fixes**: Fixed minimize (`—`), close (`×`), and capsule expand click handlers.
- **Multi-task grouping & per-chat switching**:
  - Groups updates by `cid + sessionPath` (falling back to `cid + projectId` with ≥ 50% plan overlap when `sessionPath` is absent), with tabbed switching and per-tab dismiss.
  - Switches immediately on `desktopChatPath` change (`300ms` lightweight UIA polling). When the active chat has no bound task and background tasks are active, collapses to a `background N` pill.
- **Expiry & restore**: 30-minute stale timeout and `localStorage`-persisted dismissals. New tasks, re-opened completed tasks, `needAttention` escalations, and updates after stale timeout automatically re-reveal. The restore button restores 1 task per click.
- Keeps `ToolbarHost.clip_box` for test compatibility while caching dual-region clips under `_clip_key`.

### 3. Token-Auth Read-Only Peer Progress Sync (`52391c5`, `63ea995`)
- Added `backend/gemini_bridge/progress_sync.py`, exposed read-only `GET /progress-feed` in `service.py`, and merged remote `progressUpdates` in `native_host.py` (**never written to local SQLite**).
- Auth via `Authorization: Bearer <token>` (minimum 16 chars). Returns `404` when unconfigured and `401` on invalid/missing token.
- **Direct connection for Tailscale & loopback**: Automatically bypasses the system proxy for `*.ts.net`, `100.64.0.0/10`, `localhost`, `127.0.0.1`, and `::1` to avoid TLS EOF errors.
- Hot-reloaded config at `%LOCALAPPDATA%\GeminiBridge\progress_sync.json`:
  ```json
  {
    "label": "Workstation",
    "token": "<shared token >= 16 chars>",
    "peers": [
      {
        "url": "https://<peer-origin>/progress-feed",
        "label": "Laptop"
      }
    ]
  }
  ```

### 4. P0/P1 Audit Fixes & Configurable Server Name (`b11172b`)
- Storage, SQLite isolation, and Windows Git path fixes across `control_store.py`, `git_tools.py`, `native_host.py`, `project_registry.py`, `service.py`, `bridge_overlay.js`, and `turn_progress.js`.
- Added `_server_name(state)`: resolves from `GEMINI_BRIDGE_SERVER_NAME` env var, then `%LOCALAPPDATA%\GeminiBridge\local_settings.json` (`"server_name"`), then falls back to the default name.

### 5. Scoped Search Walk & Search Timeout (`81efe83`)
- `backend/gemini_bridge/project_tree.py`: walks directly from the `under` directory and preloads `.gitignore` only along the ancestor chain.
- Added `SEARCH_TIMEOUT = 20.0` (while keeping `REGEX_SEARCH_TIMEOUT = 5.0`).

### 6. Stricter Step-by-Step Progress Reminders (`fd185f3`)
- Updated `service.py`, `permission_engine.py`, and `backend/tests/test_progress.py` so multi-step tasks keep checklist labels stable, mark finished items `done` immediately, and send a closing `stage="verify"` update before replying.
- Lowered `_PROGRESS_HINT_CALLS` from `4` to `3` and removed `(skip if wrapping up)`.

### 7. Additional Local Customizations (`cba0b5e`)
- CJK path and drive-root workspace naming / renaming (`cli.py`, `workspace_admin.py`, `desktop_ui.py`).
- Per-machine connector name via `local_settings.json` and `defaultConnectorName` in `desktop_drawer.js` / `content_boot.js`.

---

## Multi-Machine Deployment (Windows)

1. Ensure `install\venv` has `websockets>=14,<16` installed (required by `relay_client.py` in `v0.3.0`).
2. Copy `backend\gemini_bridge\*.py` and `locales` to `%LOCALAPPDATA%\GeminiBridge\install\venv\Lib\site-packages\gemini_bridge\`, and desktop UI assets (`extension\src\*`, `icons`, `locales`) to `ui_assets\`.
3. If using the browser extension, sync the unpacked extension folder (preserving `"key"` in `manifest.json` so the extension ID remains unchanged), reload it in `edge://extensions` / `chrome://extensions`, and refresh Gemini tabs.
4. Set per-machine `"server_name"` in `local_settings.json` and `defaultConnectorName` in `desktop_drawer.js` / `content_boot.js`.
5. Configure identical `token` and peer `/progress-feed` URLs in both machines' `progress_sync.json`.
6. Restart Gemini Bridge and verify `GET /progress-feed` returns `200` with token and `401` without.

---

## Commit Index (`custom/v0.3.0`)

| Commit | Summary |
| --- | --- |
| `1253787` | `docs: rewrite README.zh-CN.md to focus on custom/v0.3.0 changes` |
| `1396812` | `feat(overlay): replace native Gemini thoughts with inline progress cards on all chats` |
| `81efe83` | `fix(search): scope walk to under path and enforce search timeout` |
| `b11172b` | `fix: apply P0/P1 audit fixes for storage, SQLite isolation, and Windows git paths` |
| `63ea995` | `fix(sync): bypass system proxy for Tailscale and loopback peers` |
| `52391c5` | `feat(sync): add token-auth read-only peer progress sync` |
| `1c814be` | `docs: document custom/v0.2.9 progress dock changes in README` |
| `fd185f3` | `feat(desktop): add floating live progress dock with per-chat switching` |
| `cba0b5e` | `feat: port local customizations to v0.2.9 (laptop name, CJK/root workspaces, workspace rename)` |

## Upstream Attribution

The core MCP server, approval control plane, native messaging host, and desktop framework come from [Sword-New-New/Gemini-Bridge](https://github.com/Sword-New-New/Gemini-Bridge) (baseline `v0.3.0` / `84b7314`), licensed under [MITNC-1.0](LICENSE).
