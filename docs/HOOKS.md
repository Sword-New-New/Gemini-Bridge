# 事件钩子与控制通道（可选）

本文件定义 **gemini-bridge 对外提供**的两条可选通道，用于让**使用者自己实现的**权限服务接管审批。

> 本项目**不提供**权限服务。这里只定义传输契约；接不接、怎么接，由使用者决定。
> 两条通道默认全部关闭；不配置时行为与旧版本完全一致。

| 方向 | 通道 | 默认 | 用途 |
|---|---|---|---|
| 出（服务 → 你的服务） | Webhook | 关闭 | 审批产生/决策、工具执行、策略变更 |
| 入（你的服务 → 服务） | 本地控制通道 | 关闭 | 查询、批准/拒绝、改策略（受白名单限制） |

SQLite 始终是唯一真源：无论是否开启 webhook，`activity` / `approvals` 都照旧写入。

---

## 1. 配置文件

路径：`<state>/hooks.json`（与 `control.sqlite3` 同目录），权限 `600`。

```json
{
  "webhook": {
    "enabled": true,
    "url": "http://127.0.0.1:10170/api/agent/v2/gemini-bridge/events",
    "secret": "换成随机串",
    "timeout": 5
  },
  "jsonl": { "enabled": false, "path": "hooks.jsonl" },
  "controlSocket": { "enabled": true, "allowAdmin": false },
  "maxAttempts": 8
}
```

环境变量可覆盖，便于容器/临时调试：

| 变量 | 覆盖项 |
|---|---|
| `GEMINI_BRIDGE_WEBHOOK_URL` | `webhook.url` |
| `GEMINI_BRIDGE_WEBHOOK_SECRET` | `webhook.secret` |
| `GEMINI_BRIDGE_CONTROL_SOCKET` | `controlSocket.enabled`（`1/true/yes`） |

`jsonl` 是排障用的本地副本，开启后每条事件同时追加到文件。

---

## 2. 事件（webhook 出站）

### 2.1 请求

```http
POST <webhook.url> HTTP/1.1
Content-Type: application/json
X-GB-Signature: sha256=<hex>
```

Body：

```json
{
  "v": 1,
  "seq": 1287,
  "kind": "approval.created",
  "instance": "https://gb.example.com",
  "ts": "2026-12-05T01:02:03.123+00:00",
  "data": {
    "approvalId": "9ebb01a1e7bc4979b17e348d245aece4",
    "connectionId": "link-...",
    "source": "Gemini · 1a2b3c4d",
    "projectId": "demo",
    "action": "run_command",
    "status": "pending",
    "summary": "run_command · /srv/demo",
    "log": null,
    "targets": ["/srv/demo"],
    "impact": "run_command · /srv/demo",
    "expiresAt": "2026-12-05T01:12:03+00:00",
    "diff": null,
    "command": "echo hello",
    "session": "/app/1a2b3c4d"
  }
}
```

`kind` 取值：

| kind | 触发 |
|---|---|
| `approval.created` | `ask` 模式生成审批（TTL 600 秒） |
| `approval.decided` | 批准（`allow_once` / `allow_similar` / `allow_all`）、拒绝、过期、取消、失效 |
| `tool.finished` | 任意工具调用结束（含 `allow` 直接执行的） |
| `policy.saved` | 项目权限被修改（`allow_all` / `allow_similar` 也会先产生一条） |
| `hook.test` | `gemini-bridge hooks test` 发出 |

`data.session` 是事件对应的已验证会话路径，例如 `/app/1a2b3c4d`，可与
`connectionId` 一起区分同一项目下的并发会话。审批事件沿用创建审批时的路径，
所以审批结束后延迟投递仍能关联。直接执行的工具事件也会携带调用的会话路径。
没有已登记会话或旧事件未记录路径时省略该字段。会话凭证 `session_token` 不会被用作会话标识。

### 2.2 签名

```text
X-GB-Signature = "sha256=" + hex(HMAC-SHA256(secret, raw_body_bytes))
```

接收方必须用**原始字节**重新计算后再比对（不要先解析 JSON 再序列化）。

### 2.3 语义

| 项 | 约定 |
|---|---|
| 投递 | 至少一次（at-least-once），可能重复、可能乱序 |
| 顺序 | `seq` 单调递增，按它排序/去重 |
| 重试 | 失败后 `2^n` 秒退避，上限 300 秒，共 `maxAttempts` 次 |
| 死信 | 超过次数标记 `delivered=-1` 并记日志，不再重试 |
| 锁 | 投递期间**不持有 SQLite 写锁**：批次先只读取出，每条投递后用自动提交写回 |
| 阻塞 | 不阻塞工具执行：独立线程 + 有界批量；事件先落盘再发 |
| 接收方 | 返回 2xx 视为成功；4xx/5xx/超时都会重试 |

**幂等责任在接收方**：按 `seq` 建唯一键即可。

### 2.4 超长事件

按顺序降级，并置 `"truncated": true`：

1. 原样投递（上限 256 KiB）；
2. 清空 `log`；
3. 清空 `diff`；
4. 只保留 `approvalId / connectionId / source / projectId / action / status`，有会话时也保留 `session`。

---

## 3. 控制通道（入站决策）

### 3.1 位置与权限

| 平台 | 地址 | 认证 |
|---|---|---|
| Linux / macOS | `<state>/control.sock` | 文件权限 `0600` + 目录 `0700` |
| Windows | 命名管道 `\\.\pipe\gemini-bridge-<hash>` | 显式 DACL：**仅当前用户 SID**；并置 `PIPE_REJECT_REMOTE_CLIENTS` |

**不监听网络端口**：设计上审批决策永不暴露到网络。跨机请自行通过 SSH 转发或 VPN 解决。

**Windows 依赖**：控制通道需要 `pywin32`（Windows 安装时的既有依赖）。缺失时会抛出明确错误，
浏览器扩展的 native host 不受影响。

已验证范围（Windows 11 10.0.26300）：当前用户可正常批单；安全描述符的 DACL 只含当前用户 SID；
`PIPE_REJECT_REMOTE_CLIENTS` 已置入 `dwPipeMode`（放 `dwOpenMode` 会得到 `ERROR_INVALID_PARAMETER`）。
跨用户与远程连接无法在单机环境构造，属于结构性保证。

### 3.2 操作白名单（默认拒绝）

控制通道**不是** `native_host.dispatch` 的透明转发：只有下表操作可通过，未列出的操作（包括后续版本新增的）一律拒绝。

| 层级 | 操作 | 开启方式 |
|---|---|---|
| 默认 | `dashboard.get` `approvals.list` `approvals.decide` `activity.list` `calls.stop` | 无需配置 |
| 管理 | `policy.save` `projects.add` `path.reveal` | `controlSocket.allowAdmin = true` |
| 永久拒绝 | `session.ticket` `session.mode` | 配置也不开启 |

拒绝时返回 `{"ok": false, "error": {"code": "denied", ...}}`，并记录一条 warning 日志。

### 3.3 协议

与 `docs/PROTOCOL.md` 的 Native Messaging v1 **完全一致**：4 字节小端长度 + UTF-8 JSON。

```json
{"v": 1, "op": "approvals.list"}
```

示例（Python，零依赖）：

```python
import json, socket, struct

path = "/home/me/.local/state/gemini-bridge/control.sock"
request = {"v": 1, "op": "approvals.decide", "id": "9ebb...", "decision": "allow_once"}
body = json.dumps(request).encode()
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.connect(path)
    s.sendall(struct.pack("=I", len(body)) + body)
    header = s.recv(4)
    size = struct.unpack("=I", header)[0]
    print(json.loads(s.recv(size)))
```

命令行等价物：

```bash
gemini-bridge ctl approvals.list
gemini-bridge ctl approvals.decide --json '{"id":"9ebb...","decision":"allow_once"}'
```

---

## 4. 决策语义与作用范围

外部工作台做按钮文案时需要区分三种批准动作：

| 决策 | 语义 | 影响范围 |
|---|---|---|
| `allow_once` | 只放行本次调用 | 不改任何策略；审批单进入 `approved`，执行完由 worker 落终态 |
| `allow_similar` | 放行"同类命令"（仅限不含管道/串联/重定向的简单命令） | 把该命令**首个词**追加进 `commandAllowPrefixes` |
| `allow_all` | 放行本次审批涉及的全部权限 | 把这些权限在该策略行里置 `allow` |

**范围**：`allow_similar` / `allow_all` 修改的是 **`connectionId` × `projectId` 这一行策略**，
不是全局、不影响其他连接，也不会跨项目生效。三者在生效时都会让同项目下其他 pending 审批失效
（`stale_approvals`），迟到的批准不会落盘。

三种批准路径都会产生 `approval.decided` 事件；`allow_all` / `allow_similar` 另外还会产生一条
`policy.saved` 事件，方便审计区分"批了一次"和"改了策略"。

---

## 5. 排障

```bash
gemini-bridge hooks show     # 配置 + outbox 计数（pending/delivered/dead）
gemini-bridge hooks test     # 发一条 hook.test 到你配的端点
gemini-bridge hooks drain    # 立即投递，打印本次统计
```

| 现象 | 检查 |
|---|---|
| `hooks show` 里 pending 只增不减 | 端点不可达或返回非 2xx；看服务日志里的 retry 行 |
| dead 增长 | 端点持续失败超过 `maxAttempts`，修好后可手动重置：`UPDATE hook_outbox SET delivered=0,attempts=0,next_at=0 WHERE delivered=-1` |
| `ctl` 报连接失败 | `controlSocket.enabled` 是否 true，且服务已重启 |
| `ctl` 返回 `denied` | 该操作不在白名单；改策略需 `controlSocket.allowAdmin=true` |
| 收到事件但审批没变化 | 决策要走控制通道回写；webhook 只负责通知 |

---

## 6. 安全边界

1. **决策即权限**：能连上控制通道的本地进程 = 能批准本机写/删/执行。通道权限靠文件 ACL，不靠网络隔离。
2. **默认拒绝**：控制通道只放行查单/批单/状态/活动/停进程；管理操作需显式开启；未知操作永久关闭。
3. **webhook 只出站**：不引入任何入站端口；接收端建议绑 `127.0.0.1` 或 tailnet。
4. **密钥**：`hooks.json` 必须 `600`；不要提交进仓库，不要放进同步盘。
5. **fail closed**：控制通道不可用或你的服务不回决策时，`ask` 会在 600 秒后过期失败，不会默认放行。

---

## 7. 后续工作（TODO）

代码里以 `TODO(observability)` / `TODO(windows)` / `TODO(config)` / `TODO(perf)` / `TODO(ci)` 标注，
统一列在这里，方便接手：

| 项 | 说明 | 位置 |
|---|---|---|
| **Windows 跨用户/远程验证** | DACL 与 `PIPE_REJECT_REMOTE_CLIENTS` 已在单用户机验证构造正确，但反例需多用户主机/域环境 | `control_socket.py` `_serve_pipe` |
| **管道并发实例** | 当前一次只挂一个实例，并发客户端靠 `ERROR_PIPE_BUSY` 重试；高并发需多实例 | `control_socket.py` `_serve_pipe` |
| **配置错误可见化** | `hooks.json` 非法时目前静默关闭两条通道，应在启动时打日志 | `hooks.py` `sink_enabled` / `service.py` |
| **清洗/投递参数可配置** | drain 间隔、prune 窗口、256 KiB 上限目前是常量 | `hooks.py` `_loop` / `_encode_event` |
| **投递连接复用** | 每事件开一条只读连接做 payload 富化，量级大时可复用 | `hooks.py` `_deliver_one` |
| **Windows CI** | 让命名管道用例在流水线真跑（当前 Linux 上跳过） | `tests/test_control_socket.py` |
