# Gemini Bridge（个人定制版 `custom/v0.3.0`）

本分支是基于上游 [Sword-New-New/Gemini-Bridge](https://github.com/Sword-New-New/Gemini-Bridge) `v0.3.0`（`84b7314`）维护的个人定制版本，主要围绕**实时进度可视化**、**多机（笔记本 + 工位）只读同步**、**Windows / 中文路径体验**和**安全性与稳定性修复**做了增强。

## 本分支核心改动

### 1. 页内思考链替换为内联进度卡（浏览器扩展 · `1396812`）
- 在 Gemini 网页中可将原生思考步骤 / 思考链替换为内联进度卡片（`extension/src/bridge_overlay.js`、`extension/src/content_boot.js`）。
- 仅在浏览器扩展端生效：桌面端 App 为独立的透明 WebView2 悬浮窗，与 Gemini Electron 客户端渲染进程隔离，无法读写客户端内部 DOM。

### 2. 桌面端悬浮实时进度条（`fd185f3`、`1c814be`）
- 涉及文件：`extension/src/bridge_overlay.js`、`extension/src/desktop_drawer.js`、`backend/gemini_bridge/desktop_toolbar.py`。
- **双区域裁剪与自由拖动**：支持胶囊 + 进度卡双区域 `SetWindowRgn` 裁剪与点击穿透；卡片与收起态胶囊可自由拖动，按左/右锚点记忆位置并限制在窗口边界内，双击顶栏复位。
- **交互修复**：修复 `—`（收起）、`×`（关闭）及胶囊展开按钮失效问题。
- **多任务聚合与会话切换**：
  - 按 `cid + sessionPath` 分组（无 `sessionPath` 时按 `cid + projectId` 及计划重合度 ≥ 50% 合并），顶部支持标签栏切换与单独关闭。
  - `desktopChatPath` 变更时立即切换（`300ms` 轻量 UIA 探测）；当前会话无绑定任务且后台有活跃任务时，自动收起为 `后台 N 个` 小胶囊。
- **过期与恢复策略**：30 分钟静默过期、关闭状态持久化至 `localStorage`；新任务、完成后再启动、`needAttention` 升级或静默后收到新更新仍会自动重新弹出。胶囊条恢复按钮仅在存在未过期的已关闭任务时显示，每次点击只恢复 1 个。
- 保留 `ToolbarHost.clip_box` 字段兼容原有单测，内部使用 `_clip_key` 做双区域缓存去重。

### 3. 多机只读进度同步（Token 鉴权 · `52391c5`、`63ea995`）
- 新增 `backend/gemini_bridge/progress_sync.py`，并在 `service.py` 暴露只读鉴权路由 `GET /progress-feed`，通过 `native_host.py` 合并远端 `progressUpdates`（**不写入本地 SQLite**）。
- 鉴权方式：请求头 `Authorization: Bearer <token>`；未配置或未启用时返回 `404`，Token 校验失败返回 `401`（Token 长度至少 `16` 位）。
- **Tailscale 与本地直连**：对 `*.ts.net`、Tailscale `100.64.0.0/10` 网段及 `localhost`/`127.0.0.1`/`::1` 自动绕过系统代理直连，避免本地代理拦截导致的 TLS EOF 错误。
- 配置文件 `%LOCALAPPDATA%\GeminiBridge\progress_sync.json` 支持热加载：
  ```json
  {
    "label": "工位",
    "token": "<与对端一致的共享 token（>=16位）>",
    "peers": [
      {
        "url": "https://<对端域名>/progress-feed",
        "label": "Laptop"
      }
    ]
  }
  ```

### 4. P0/P1 审计修复与可配置服务名（`b11172b`）
- 修复存储、SQLite 实例隔离与 Windows Git 路径相关问题（`control_store.py`、`git_tools.py`、`native_host.py`、`project_registry.py`、`service.py`、`bridge_overlay.js`、`turn_progress.js`）。
- 新增 `_server_name(state)`：优先读取环境变量 `GEMINI_BRIDGE_SERVER_NAME`，其次读取 `%LOCALAPPDATA%\GeminiBridge\local_settings.json` 中的 `"server_name"`，最后回退默认名称。

### 5. 搜索范围收敛与超时保护（`81efe83`）
- `backend/gemini_bridge/project_tree.py`：`os.walk` 直接从 `under` 目标目录开始，仅沿祖先链预加载 `.gitignore`，避免遍历无关兄弟目录。
- 新增 `SEARCH_TIMEOUT = 20.0`（正则搜索维持 `REGEX_SEARCH_TIMEOUT = 5.0`），防止大目录搜索长时间阻塞。

### 6. 更严格的逐项进度提醒（`fd185f3`）
- 涉及文件：`backend/gemini_bridge/service.py`、`backend/gemini_bridge/permission_engine.py`、`backend/tests/test_progress.py`。
- 在 MCP 指令与 `report_progress` 工具说明中要求保持步骤文案稳定、每完成一项立刻标 `done`、最终回复前必发 `stage="verify"` 收尾更新。
- 将 `_PROGRESS_HINT_CALLS` 从 `4` 调至 `3`，并移除原本收尾时跳过提醒的说明。

### 7. 其他本地定制（`cba0b5e`）
- 支持中文路径与磁盘根目录工作区命名及重命名（`cli.py`、`workspace_admin.py`、`desktop_ui.py`）。
- 桌面端与扩展端的默认连接名可通过 `local_settings.json` 或 `desktop_drawer.js` / `content_boot.js` 中的 `defaultConnectorName` 按机器区分。

---

## 多机部署与更新步骤（Windows）

1. **依赖检查**：确保 `install\venv` 已安装 `websockets>=14,<16`（`v0.3.0` 新增 `relay_client.py` 依赖）。
2. **同步运行文件**：
   - 将 `backend\gemini_bridge\*.py` 与 `locales` 覆盖到 `%LOCALAPPDATA%\GeminiBridge\install\venv\Lib\site-packages\gemini_bridge\`。
   - 将桌面端需要的 `extension\src\*`、`icons`、`locales` 覆盖到同目录下的 `ui_assets\`。
   - 若使用浏览器扩展，同步更新解压加载的扩展目录（保留原有 `manifest.json` 中的 `"key"` 以维持扩展 ID 不变），在 `edge://extensions` / `chrome://extensions` 重新加载扩展并刷新 Gemini 标签页。
3. **区分本机名称**：
   - 在 `%LOCALAPPDATA%\GeminiBridge\local_settings.json` 设置 `"server_name"`（例如 `"gemini bridge 工位"`）。
   - 如需同步默认 `@` 激活名，同步修改 `ui_assets\desktop_drawer.js` 与扩展 `content_boot.js` 的 `defaultConnectorName`。
4. **配置多机同步**：在双方写入相同的 `progress_sync.json` `token` 与对方 `/progress-feed` 地址。
5. **重启 Gemini Bridge**：重启后可通过 `GET http://127.0.0.1:<port>/progress-feed` 与对端公网 URL 验证（带 Token 返回 `200`，不带 Token 返回 `401`）。

---

## 提交历史索引（`custom/v0.3.0`）

| 提交 | 说明 |
| --- | --- |
| `1396812` | `feat(overlay): replace native Gemini thoughts with inline progress cards on all chats` |
| `81efe83` | `fix(search): scope walk to under path and enforce search timeout` |
| `b11172b` | `fix: apply P0/P1 audit fixes for storage, SQLite isolation, and Windows git paths` |
| `63ea995` | `fix(sync): bypass system proxy for Tailscale and loopback peers` |
| `52391c5` | `feat(sync): add token-auth read-only peer progress sync` |
| `1c814be` | `docs: document custom/v0.2.9 progress dock changes in README` |
| `fd185f3` | `feat(desktop): add floating live progress dock with per-chat switching` |
| `cba0b5e` | `feat: port local customizations to v0.2.9 (laptop name, CJK/root workspaces, workspace rename)` |

## 上游说明

基础 MCP 服务、权限控制面、浏览器原生通信与桌面端框架来自上游项目 [Sword-New-New/Gemini-Bridge](https://github.com/Sword-New-New/Gemini-Bridge)（基线 `v0.3.0` / `84b7314`），协议见 [LICENSE](LICENSE)（MITNC-1.0）。完整英文上游文档见 [README.md](README.md)。
