from __future__ import annotations

import json
import subprocess
import sys
import threading
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .agent import review_finding, list_models, review_finding_stream
from .reporters import write_reports
from .scanner import scan_project


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
SESSION_FILE = Path(__file__).resolve().parent.parent.parent / ".javasecatlas_session.json"


class GuiState:
    def __init__(self, default_target: Path | None = None):
        self.default_target = default_target
        self.last_target: Path | None = default_target
        self.last_result: dict[str, Any] | None = None
        self.last_scan_error: str | None = None
        self.agent_api_url: str = ""
        self.agent_api_key: str = ""
        self.agent_model: str = ""
        self.agent_timeout: int = 90
        self.lock = threading.Lock()

    def save_session(self) -> None:
        try:
            data = {
                "last_target": str(self.last_target) if self.last_target else "",
                "agent_api_url": self.agent_api_url,
                "agent_api_key": self.agent_api_key,
                "agent_model": self.agent_model,
                "agent_timeout": self.agent_timeout,
            }
            SESSION_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            pass

    @staticmethod
    def load_session(default_target: Path | None = None) -> "GuiState":
        state = GuiState(default_target=default_target)
        try:
            if SESSION_FILE.is_file():
                data = json.loads(SESSION_FILE.read_text(encoding="utf-8"))
                state.agent_api_url = str(data.get("agent_api_url") or "")
                state.agent_api_key = str(data.get("agent_api_key") or "")
                state.agent_model = str(data.get("agent_model") or "")
                state.agent_timeout = int(data.get("agent_timeout") or 90)
                saved_target = str(data.get("last_target") or "")
                if saved_target and (not default_target):
                    p = Path(saved_target)
                    if p.is_dir():
                        state.default_target = p
                        state.last_target = p
        except (OSError, json.JSONDecodeError, ValueError):
            pass
        return state


def serve_gui(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    target: Path | None = None,
    open_browser: bool = True,
) -> int:
    state = GuiState.load_session(default_target=target.resolve() if target else None)
    handler = _handler_for_state(state)
    httpd = ThreadingHTTPServer((host, port), handler)
    url = f"http://{host}:{httpd.server_port}/"
    print(f"JavaSecAtlas GUI: {url}")
    if target:
        print(f"Default target: {target.resolve()}")
    if open_browser:
        webbrowser.open(url)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping JavaSecAtlas GUI.")
    finally:
        httpd.server_close()
    return 0


def _handler_for_state(state: GuiState):
    class JavaSecAtlasGuiHandler(BaseHTTPRequestHandler):
        server_version = "JavaSecAtlasGUI/0.1"

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                self._send_html(INDEX_HTML)
                return
            if parsed.path == "/assets/app.css":
                self._send_text(APP_CSS, "text/css; charset=utf-8")
                return
            if parsed.path == "/assets/app.js":
                self._send_text(APP_JS, "application/javascript; charset=utf-8")
                return
            if parsed.path == "/api/state":
                self._send_json(_state_payload(state))
                return
            if parsed.path == "/api/source":
                self._handle_source(parsed)
                return
            if parsed.path == "/api/agent/config":
                with state.lock:
                    config = {
                        "api_url": state.agent_api_url,
                        "api_key": state.agent_api_key,
                        "model": state.agent_model,
                        "timeout": state.agent_timeout,
                    }
                self._send_json({"ok": True, "config": config})
                return
            if parsed.path == "/api/agent/models":
                self._handle_agent_models()
                return
            self._send_error(HTTPStatus.NOT_FOUND, "未找到请求的资源")

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/api/scan":
                self._handle_scan()
                return
            if parsed.path == "/api/agent/review":
                self._handle_agent_review()
                return
            if parsed.path == "/api/agent/review/stream":
                self._handle_agent_review_stream()
                return
            if parsed.path == "/api/report":
                self._handle_report()
                return
            if parsed.path == "/api/agent/config":
                self._handle_agent_config()
                return
            if parsed.path == "/api/browse":
                self._handle_browse()
                return
            self._send_error(HTTPStatus.NOT_FOUND, "未找到请求的资源")

        def log_message(self, format: str, *args: Any) -> None:
            print(f"[gui] {self.address_string()} - {format % args}")

        def _handle_scan(self) -> None:
            payload = self._read_json()
            target_raw = str(payload.get("target") or "").strip()
            if not target_raw:
                self._send_error(HTTPStatus.BAD_REQUEST, "请填写目标项目目录")
                return
            target = Path(target_raw).expanduser().resolve()
            if not target.exists() or not target.is_dir():
                self._send_error(HTTPStatus.BAD_REQUEST, f"目标不是有效目录: {target}")
                return

            try:
                result = scan_project(target)
            except Exception as exc:  # pragma: no cover - defensive API boundary
                with state.lock:
                    state.last_target = target
                    state.last_result = None
                    state.last_scan_error = str(exc)
                self._send_error(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc))
                return

            result_dict = result.to_dict()
            with state.lock:
                state.last_target = target
                state.last_result = result_dict
                state.last_scan_error = None
                state.save_session()
            self._send_json({"ok": True, "result": result_dict})

        def _handle_source(self, parsed: urllib.parse.ParseResult) -> None:
            query = urllib.parse.parse_qs(parsed.query)
            relative_file = (query.get("file") or [""])[0]
            line_raw = (query.get("line") or ["1"])[0]
            radius_raw = (query.get("radius") or ["80"])[0]
            if not relative_file:
                self._send_error(HTTPStatus.BAD_REQUEST, "缺少文件参数")
                return

            with state.lock:
                target = state.last_target
            if not target:
                self._send_error(HTTPStatus.BAD_REQUEST, "请先扫描目标项目")
                return

            try:
                line = int(line_raw)
                radius = max(1, min(200, int(radius_raw)))
                source = _source_context(target, relative_file, line, radius)
            except Exception as exc:
                self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            self._send_json(source)

        def _handle_agent_review(self) -> None:
            payload = self._read_json()
            finding = payload.get("finding")
            if not finding:
                self._send_error(HTTPStatus.BAD_REQUEST, "缺少 finding 参数")
                return

            with state.lock:
                target = state.last_target
                result = state.last_result
                agent_timeout = state.agent_timeout or None
                api_url = state.agent_api_url or None
                api_key = state.agent_api_key or None
                model = state.agent_model or None
            if not target or not result:
                self._send_error(HTTPStatus.BAD_REQUEST, "请先扫描目标项目")
                return

            try:
                review = review_finding(
                    root=target,
                    finding=finding,
                    routes=result.get("routes") or [],
                    security_annotations=result.get("security_annotations") or [],
                    radius=int(payload.get("radius") or 80),
                    api_url=api_url,
                    api_key=api_key,
                    model=model,
                    agent_timeout=agent_timeout,
                    scanned_files=result.get("project", {}).get("scanned_files") or [],
                )
            except Exception as exc:
                self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            self._send_json({"ok": True, "review": review})

        def _handle_agent_review_stream(self) -> None:
            payload = self._read_json()
            finding = payload.get("finding")
            if not finding:
                self._send_error(HTTPStatus.BAD_REQUEST, "缺少 finding 参数")
                return

            with state.lock:
                target = state.last_target
                result = state.last_result
                agent_timeout = state.agent_timeout or None
                api_url = state.agent_api_url or None
                api_key = state.agent_api_key or None
                model = state.agent_model or None
            if not target or not result:
                self._send_error(HTTPStatus.BAD_REQUEST, "请先扫描目标项目")
                return

            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            try:
                for event in review_finding_stream(
                    root=target,
                    finding=finding,
                    routes=result.get("routes") or [],
                    security_annotations=result.get("security_annotations") or [],
                    radius=int(payload.get("radius") or 80),
                    api_url=api_url,
                    api_key=api_key,
                    model=model,
                    agent_timeout=agent_timeout,
                    scanned_files=result.get("project", {}).get("scanned_files") or [],
                ):
                    line = json.dumps(event, ensure_ascii=False) + "\n"
                    self.wfile.write(line.encode("utf-8"))
                    self.wfile.flush()
            except Exception:
                error_event = json.dumps(
                    {"type": "error", "message": "复核过程发生内部错误"}, ensure_ascii=False
                ) + "\n"
                try:
                    self.wfile.write(error_event.encode("utf-8"))
                    self.wfile.flush()
                except Exception:
                    pass

        def _handle_agent_config(self) -> None:
            payload = self._read_json()
            api_url = str(payload.get("api_url") or "").strip()
            api_key = str(payload.get("api_key") or "").strip()
            model = str(payload.get("model") or "").strip()
            timeout_raw = payload.get("timeout")
            try:
                timeout = max(1, min(3600, int(timeout_raw))) if timeout_raw is not None else 90
            except (TypeError, ValueError):
                self._send_error(HTTPStatus.BAD_REQUEST, "超时时间必须是有效数字")
                return
            with state.lock:
                state.agent_api_url = api_url
                state.agent_api_key = api_key
                state.agent_model = model
                state.agent_timeout = timeout
                state.save_session()
            self._send_json({
                "ok": True,
                "config": {"api_url": api_url, "api_key": api_key, "model": model, "timeout": timeout},
            })

        def _handle_browse(self) -> None:
            try:
                result = subprocess.run(
                    [
                        sys.executable, "-c",
                        "from tkinter import Tk; from tkinter.filedialog import askdirectory; "
                        "root=Tk(); root.withdraw(); root.attributes('-topmost', True); "
                        "print(askdirectory(title='选择 Java 项目目录')); root.destroy()",
                    ],
                    capture_output=True, text=True, timeout=60, check=False,
                )
                selected = result.stdout.strip()
                if selected:
                    self._send_json({"ok": True, "path": selected})
                else:
                    self._send_json({"ok": True, "path": ""})
            except Exception as exc:
                self._send_error(HTTPStatus.INTERNAL_SERVER_ERROR, f"无法打开文件选择器: {exc}")

        def _handle_agent_models(self) -> None:
            with state.lock:
                api_url = state.agent_api_url
                api_key = state.agent_api_key
            if not api_url or not api_key:
                self._send_error(HTTPStatus.BAD_REQUEST, "请先配置 API 地址和 API Key")
                return
            try:
                models = list_models(api_url, api_key, timeout=30)
            except Exception as exc:
                self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            self._send_json({"ok": True, "models": models})

        def _handle_report(self) -> None:
            payload = self._read_json()
            out_raw = str(payload.get("out") or "reports").strip()
            formats = payload.get("formats") or ["html", "json", "sarif"]
            if isinstance(formats, str):
                formats = [formats]

            with state.lock:
                target = state.last_target
                result = state.last_result
            if not target or not result:
                self._send_error(HTTPStatus.BAD_REQUEST, "请先扫描目标项目")
                return

            try:
                scan_result = _scan_result_from_dict(result)
                output_dir = Path(out_raw).expanduser().resolve()
                written = write_reports(scan_result, output_dir, list(formats))
            except Exception as exc:
                self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            self._send_json({"ok": True, "written": [str(path) for path in written]})

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            if not raw:
                return {}
            return json.loads(raw.decode("utf-8"))

        def _send_json(self, payload: dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html: str) -> None:
            self._send_text(html, "text/html; charset=utf-8")

        def _send_text(self, text: str, content_type: str | None = None) -> None:
            body = text.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type or "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_error(self, status: HTTPStatus, message: str) -> None:
            payload = {"ok": False, "error": message}
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return JavaSecAtlasGuiHandler


def _state_payload(state: GuiState) -> dict[str, Any]:
    with state.lock:
        return {
            "ok": True,
            "default_target": str(state.default_target) if state.default_target else "",
            "last_target": str(state.last_target) if state.last_target else "",
            "last_result": state.last_result,
            "last_scan_error": state.last_scan_error,
            "agent_config": {
                "api_url": state.agent_api_url,
                "api_key": state.agent_api_key,
                "model": state.agent_model,
                "timeout": state.agent_timeout,
            },
        }


def _source_context(root: Path, relative_file: str, line: int, radius: int) -> dict[str, Any]:
    from .agent import read_source_context

    return read_source_context(root, relative_file, line, radius=radius)


def _scan_result_from_dict(data: dict[str, Any]):
    from .models import Finding, ProjectInfo, Route, ScanResult, SecurityAnnotation

    return ScanResult(
        project=ProjectInfo(**data["project"]),
        routes=[Route(**item) for item in data.get("routes", [])],
        security_annotations=[
            SecurityAnnotation(**item) for item in data.get("security_annotations", [])
        ],
        findings=[Finding(**item) for item in data.get("findings", [])],
        generated_at=data.get("generated_at"),
        tool=data.get("tool", "JavaSecAtlas"),
        version=data.get("version", "0.1.0"),
    )


INDEX_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>JavaSecAtlas 审计工作台</title>
  <link rel="stylesheet" href="/assets/app.css">
</head>
<body>
  <div class="shell">
    <aside class="sidebar">
      <div class="brand">
        <div class="brand-mark">JSA</div>
        <div>
          <h1>JavaSecAtlas</h1>
          <p>本地 Java 安全审计工作台</p>
        </div>
      </div>

      <form id="scan-form" class="scan-form">
        <label for="target">目标项目</label>
        <div class="target-row">
          <textarea id="target" rows="3" spellcheck="false" placeholder="C:\\path\\to\\java-project"></textarea>
          <button id="browse-button" type="button" class="secondary" title="浏览文件夹">浏览...</button>
        </div>
        <button id="scan-button" type="submit">扫描</button>
      </form>

      <div id="status" class="status">就绪。</div>

      <section class="metrics" aria-label="扫描指标">
        <div><span>文件</span><strong id="metric-files">0</strong></div>
        <div><span>路由</span><strong id="metric-routes">0</strong></div>
        <div><span>发现项</span><strong id="metric-findings">0</strong></div>
        <div><span>高</span><strong id="metric-high" class="metric-high">0</strong></div>
        <div><span>中</span><strong id="metric-medium" class="metric-medium">0</strong></div>
        <div><span>低</span><strong id="metric-low" class="metric-low">0</strong></div>
      </section>

      <section class="filters">
        <label for="search">搜索</label>
        <input id="search" type="search" placeholder="规则、文件、证据">
        <label for="severity">严重性</label>
        <select id="severity">
          <option value="">全部严重性</option>
          <option value="high">高危</option>
          <option value="medium">中危</option>
          <option value="low">低危</option>
        </select>
      </section>

      <button id="write-report" type="button" class="secondary">写出报告</button>

      <section class="agent-settings">
        <div class="section-header">
          <span>Agent 配置</span>
          <button id="toggle-agent" type="button" class="icon-btn" title="展开/收起">&or;</button>
        </div>
        <div id="agent-body" class="agent-body collapsed">
          <label for="agent-api-url">API 地址</label>
          <input id="agent-api-url" type="text" spellcheck="false" placeholder="https://api.openai.com/v1">
          <label for="agent-api-key">API Key</label>
          <input id="agent-api-key" type="password" spellcheck="false" placeholder="sk-...">
          <label>模型</label>
          <div class="model-row">
            <button id="agent-fetch-models" type="button" class="secondary">获取模型列表</button>
            <select id="agent-model-select" class="hidden">
              <option value="">-- 请选择模型 --</option>
            </select>
          </div>
          <label for="agent-timeout">超时 (秒)</label>
          <input id="agent-timeout" type="number" min="1" max="3600" value="90">
          <div class="agent-actions">
            <button id="agent-save" type="button">保存</button>
            <button id="agent-clear" type="button" class="secondary">清除</button>
          </div>
          <div id="agent-status" class="agent-status"></div>
        </div>
      </section>
    </aside>

    <main class="workspace">
      <nav class="tabs" aria-label="视图">
        <button class="tab active" data-view="findings">发现项</button>
        <button class="tab" data-view="routes">路由</button>
        <button class="tab" data-view="files">文件</button>
      </nav>

      <section id="view-findings" class="view active">
        <div id="findings-list" class="list empty">运行扫描后查看发现项。</div>
      </section>

      <section id="view-routes" class="view">
        <div id="routes-table" class="table-wrap empty">运行扫描后查看路由。</div>
      </section>

      <section id="view-files" class="view">
        <div id="files-list" class="list empty">运行扫描后查看已扫描文件。</div>
      </section>
    </main>

    <aside class="detail">
      <header class="detail-header">
        <div>
          <span id="detail-kicker">未选择</span>
          <h2 id="detail-title">选择一个发现项</h2>
        </div>
        <button id="agent-review" type="button" class="secondary" disabled>Agent 复核</button>
        <button id="agent-review-all" type="button" class="secondary" disabled title="复核全部发现项">复核全部</button>
      </header>
      <div id="detail-meta" class="detail-meta"></div>
      <section>
        <h3>源码上下文</h3>
        <pre id="source-context" class="code-panel">尚未加载源码。</pre>
      </section>
      <section>
        <h3>复核记录</h3>
        <pre id="agent-output" class="agent-panel">尚未请求 Agent 复核。</pre>
      </section>
    </aside>
  </div>
  <script src="/assets/app.js"></script>
</body>
</html>
"""


APP_CSS = """
:root {
  color-scheme: light;
  --bg: #eef1f4;
  --panel: #ffffff;
  --panel-2: #f7f9fb;
  --text: #151a20;
  --muted: #66707a;
  --border: #d6dde5;
  --accent: #0b6bcb;
  --accent-strong: #084f98;
  --high: #c0262d;
  --medium: #b26a00;
  --low: #2563a8;
  --ok: #0f7b4b;
  --shadow: 0 14px 40px rgba(20, 31, 43, 0.08);
}

* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font: 14px/1.45 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}
button, input, textarea, select { font: inherit; }
button {
  border: 0;
  border-radius: 6px;
  background: var(--accent);
  color: #fff;
  min-height: 38px;
  padding: 0 14px;
  cursor: pointer;
}
button:hover { background: var(--accent-strong); }
button:disabled { background: #aeb8c2; cursor: not-allowed; }
button.secondary {
  background: #e7edf3;
  color: #1f2933;
  border: 1px solid var(--border);
}
button.secondary:hover { background: #dae4ee; }
label {
  display: block;
  margin: 0 0 6px;
  color: var(--muted);
  font-size: 12px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0;
}
input, textarea, select {
  width: 100%;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: #fff;
  color: var(--text);
  padding: 9px 10px;
  outline: none;
}
textarea {
  resize: vertical;
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  font-size: 12px;
}
input:focus, textarea:focus, select:focus {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px rgba(11, 107, 203, 0.14);
}
.shell {
  display: grid;
  grid-template-columns: minmax(260px, 320px) minmax(420px, 1fr) minmax(380px, 560px);
  height: 100vh;
  min-height: 720px;
}
.sidebar, .detail {
  background: var(--panel);
  border-right: 1px solid var(--border);
  padding: 18px;
  overflow: auto;
}
.detail {
  border-right: 0;
  border-left: 1px solid var(--border);
}
.brand {
  display: flex;
  gap: 12px;
  align-items: center;
  margin-bottom: 22px;
}
.brand-mark {
  display: grid;
  place-items: center;
  width: 44px;
  height: 44px;
  border-radius: 8px;
  background: #15202b;
  color: #fff;
  font-weight: 800;
  letter-spacing: 0;
}
.brand h1 {
  margin: 0;
  font-size: 19px;
  line-height: 1.2;
}
.brand p {
  margin: 3px 0 0;
  color: var(--muted);
  font-size: 12px;
}
.scan-form {
  display: grid;
  gap: 10px;
}
.target-row {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 8px;
  align-items: start;
}
.target-row button {
  white-space: nowrap;
}
.status {
  margin: 14px 0;
  padding: 10px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--panel-2);
  color: var(--muted);
  min-height: 42px;
}
.status.error { color: var(--high); border-color: rgba(192, 38, 45, 0.35); background: #fff5f5; }
.metrics {
  display: grid;
  grid-template-columns: 1fr 1fr 1fr;
  gap: 10px;
  margin-bottom: 18px;
}
.metrics div {
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 10px;
  background: var(--panel-2);
}
.metrics span {
  display: block;
  color: var(--muted);
  font-size: 12px;
}
.metrics strong {
  display: block;
  margin-top: 4px;
  font-size: 24px;
}
.metric-high { color: var(--high); }
.metric-medium { color: var(--medium); }
.metric-low { color: var(--low); }
.filters {
  display: grid;
  gap: 10px;
  margin-bottom: 14px;
}
.agent-settings {
  margin-top: 14px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
}
.section-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 10px;
}
.section-header span {
  font-size: 13px;
  font-weight: 700;
  text-transform: uppercase;
  color: var(--muted);
  letter-spacing: 0;
}
.icon-btn {
  background: transparent;
  color: var(--muted);
  border: 1px solid var(--border);
  min-height: 26px;
  padding: 0 8px;
  font-size: 16px;
  line-height: 1;
  border-radius: 4px;
}
.icon-btn:hover { background: #e7edf3; color: var(--text); }
.agent-body { display: grid; gap: 10px; }
.agent-body.collapsed { display: none; }
#agent-api-key {
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  letter-spacing: -0.5px;
}
.model-row {
  display: grid;
  gap: 8px;
}
#agent-model-select.hidden {
  display: none;
}
.agent-actions {
  display: flex;
  gap: 8px;
}
.agent-actions button { flex: 1; }
.agent-status {
  font-size: 12px;
  color: var(--ok);
  min-height: 18px;
  padding: 4px 8px;
  border-radius: 4px;
  background: #edf7f1;
}
.agent-status.error {
  color: var(--high);
  background: #fff5f5;
}
.agent-status.warn {
  color: #7a4900;
  background: #fffce6;
}
.workspace {
  min-width: 0;
  padding: 16px;
  overflow: hidden;
  display: flex;
  flex-direction: column;
}
.tabs {
  display: flex;
  gap: 6px;
  border-bottom: 1px solid var(--border);
  margin: 0 0 14px;
  padding-bottom: 8px;
}
.tab {
  background: transparent;
  color: var(--muted);
  border: 1px solid transparent;
}
.tab:hover, .tab.active {
  color: var(--text);
  background: var(--panel);
  border-color: var(--border);
}
.view {
  display: none;
  min-height: 0;
  overflow: auto;
}
.view.active {
  display: block;
}
.list {
  display: grid;
  gap: 10px;
}
.empty {
  min-height: 180px;
  display: grid;
  place-items: center;
  color: var(--muted);
  background: rgba(255, 255, 255, 0.65);
  border: 1px dashed var(--border);
  border-radius: 8px;
}
.finding-card, .file-card {
  background: var(--panel);
  border: 1px solid var(--border);
  border-left: 5px solid var(--low);
  border-radius: 8px;
  padding: 13px 14px;
  cursor: pointer;
  box-shadow: 0 1px 0 rgba(20, 31, 43, 0.04);
}
.finding-card:hover, .finding-card.active {
  border-color: #9db7d1;
  box-shadow: var(--shadow);
}
.finding-card.high { border-left-color: var(--high); }
.finding-card.medium { border-left-color: var(--medium); }
.finding-card.low { border-left-color: var(--low); }
.finding-top {
  display: flex;
  align-items: start;
  justify-content: space-between;
  gap: 10px;
}
.finding-title {
  font-weight: 760;
  font-size: 15px;
}
.badge {
  display: inline-flex;
  align-items: center;
  min-height: 22px;
  border-radius: 999px;
  padding: 0 8px;
  font-size: 12px;
  font-weight: 700;
  background: #eef2f7;
  color: #1f2933;
}
.badge.high { background: #fde8e8; color: var(--high); }
.badge.medium { background: #fff3d8; color: #7a4900; }
.badge.low { background: #e6f0fb; color: var(--low); }
.finding-meta {
  margin-top: 7px;
  color: var(--muted);
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  font-size: 12px;
  overflow-wrap: anywhere;
}
.finding-message {
  margin-top: 8px;
  color: #2f3a45;
}
.table-wrap {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: auto;
}
table {
  width: 100%;
  border-collapse: collapse;
  min-width: 760px;
}
th, td {
  text-align: left;
  padding: 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  background: var(--panel-2);
  font-size: 12px;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0;
}
td code, .detail-meta code {
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  font-size: 12px;
  overflow-wrap: anywhere;
}
.detail-header {
  display: flex;
  align-items: start;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}
.detail-header h2 {
  margin: 2px 0 0;
  font-size: 20px;
  line-height: 1.2;
}
#detail-kicker {
  color: var(--muted);
  font-size: 12px;
  font-weight: 800;
  text-transform: uppercase;
}
.detail-meta {
  display: grid;
  gap: 8px;
  margin-bottom: 16px;
  color: #2f3a45;
}
.detail h3 {
  margin: 18px 0 8px;
  font-size: 13px;
  text-transform: uppercase;
  color: var(--muted);
  letter-spacing: 0;
}
.code-panel, .agent-panel {
  margin: 0;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: #101820;
  color: #e9f0f7;
  padding: 12px;
  white-space: pre-wrap;
  overflow: auto;
  max-height: 44vh;
  font: 12px/1.5 ui-monospace, SFMono-Regular, Consolas, monospace;
}
.agent-panel {
  background: #fff;
  color: #1f2933;
  max-height: 36vh;
}
.stream-progress {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 0;
  color: var(--accent);
  font-size: 13px;
}
.spinner {
  display: inline-block;
  width: 14px;
  height: 14px;
  border: 2px solid var(--border);
  border-top-color: var(--accent);
  border-radius: 50%;
  animation: spin 0.8s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }
.stream-file {
  padding: 4px 10px;
  margin: 4px 0;
  background: #f0f7ff;
  border-left: 3px solid var(--accent);
  border-radius: 0 4px 4px 0;
  font-size: 12px;
  color: var(--accent-strong);
}
.stream-render {
  line-height: 1.65;
  word-wrap: break-word;
}
.stream-render h1, .stream-render h2, .stream-render h3, .stream-render h4 {
  margin: 14px 0 6px;
  color: #1a1a2e;
}
.stream-render h1 { font-size: 20px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }
.stream-render h2 { font-size: 17px; }
.stream-render h3 { font-size: 15px; }
.stream-render h4 { font-size: 14px; }
.stream-render p { margin: 6px 0; }
.stream-render ul, .stream-render ol { margin: 4px 0; padding-left: 20px; }
.stream-render li { margin: 2px 0; }
.stream-render code {
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  font-size: 12px;
  background: #f0f2f5;
  padding: 1px 5px;
  border-radius: 3px;
}
.stream-render pre.md-code {
  background: #101820;
  color: #e9f0f7;
  padding: 12px;
  border-radius: 8px;
  overflow: auto;
  max-height: 400px;
  margin: 8px 0;
}
.stream-render pre.md-code code {
  background: none;
  padding: 0;
  color: inherit;
  font-size: 12px;
  line-height: 1.5;
}
.stream-render strong { color: #1a1a2e; }
.stream-render hr { border: 0; border-top: 1px solid var(--border); margin: 14px 0; }
.line-focus {
  display: block;
  background: rgba(255, 221, 87, 0.18);
}
@media (max-width: 1180px) {
  .shell {
    grid-template-columns: 280px 1fr;
    height: auto;
    min-height: 100vh;
  }
  .detail {
    grid-column: 1 / -1;
    border-left: 0;
    border-top: 1px solid var(--border);
  }
}
@media (max-width: 760px) {
  .shell {
    grid-template-columns: 1fr;
  }
  .sidebar, .workspace, .detail {
    border: 0;
  }
}
"""


APP_JS = r"""
const state = {
  result: null,
  selectedFinding: null,
  filteredFindings: [],
};

const els = {
  form: document.querySelector("#scan-form"),
  target: document.querySelector("#target"),
  browseButton: document.querySelector("#browse-button"),
  scanButton: document.querySelector("#scan-button"),
  status: document.querySelector("#status"),
  metrics: {
    files: document.querySelector("#metric-files"),
    routes: document.querySelector("#metric-routes"),
    findings: document.querySelector("#metric-findings"),
    high: document.querySelector("#metric-high"),
    medium: document.querySelector("#metric-medium"),
    low: document.querySelector("#metric-low"),
  },
  search: document.querySelector("#search"),
  severity: document.querySelector("#severity"),
  findingsList: document.querySelector("#findings-list"),
  routesTable: document.querySelector("#routes-table"),
  filesList: document.querySelector("#files-list"),
  detailKicker: document.querySelector("#detail-kicker"),
  detailTitle: document.querySelector("#detail-title"),
  detailMeta: document.querySelector("#detail-meta"),
  sourceContext: document.querySelector("#source-context"),
  agentButton: document.querySelector("#agent-review"),
  agentButtonAll: document.querySelector("#agent-review-all"),
  agentOutput: document.querySelector("#agent-output"),
  reportButton: document.querySelector("#write-report"),
  agentToggle: document.querySelector("#toggle-agent"),
  agentBody: document.querySelector("#agent-body"),
  agentApiUrl: document.querySelector("#agent-api-url"),
  agentApiKey: document.querySelector("#agent-api-key"),
  agentFetchModels: document.querySelector("#agent-fetch-models"),
  agentModelSelect: document.querySelector("#agent-model-select"),
  agentTimeout: document.querySelector("#agent-timeout"),
  agentSave: document.querySelector("#agent-save"),
  agentClear: document.querySelector("#agent-clear"),
  agentStatus: document.querySelector("#agent-status"),
};

const SEVERITY_LABELS = {
  high: "高危",
  medium: "中危",
  low: "低危",
};

const CONFIDENCE_LABELS = {
  high: "高",
  medium: "中",
  low: "低",
};

const FINDING_TEXT = {
  "java.ssrf.network-sink": {
    title: "潜在 SSRF 网络请求 sink",
    message: "网络请求 sink 附近存在请求可控输入。",
    recommendation: "校验并规范化目标 URL，强制协议和主机白名单，阻断私有地址段，并设置请求超时。",
  },
  "java.xxe.insecure-parser": {
    title: "XML 解析器可能允许 XXE",
    message: "XML 解析器创建位置附近没有发现 XXE 加固配置。",
    recommendation: "解析不可信 XML 前禁用 DTD 和外部实体，启用安全处理，并限制外部 DTD/schema 访问。",
  },
  "java.spel.expression-injection": {
    title: "潜在 SpEL 表达式注入",
    message: "表达式解析逻辑附近存在请求可控输入。",
    recommendation: "避免求值用户可控表达式；如必须支持表达式，使用受限 evaluation context 并对白名单操作进行约束。",
  },
  "java.path-traversal.filesystem-sink": {
    title: "潜在路径穿越文件系统 sink",
    message: "文件系统操作疑似使用请求可控路径，且附近缺少规范化和边界检查。",
    recommendation: "基于固定根目录解析路径，进行规范化或 canonicalize，并强制最终路径仍位于预期目录内。",
  },
  "java.file-upload.unsafe-write": {
    title: "潜在不安全文件上传写入",
    message: "Multipart 上传内容写入磁盘时，附近缺少扩展名、大小、内容类型或路径边界检查。",
    recommendation: "校验扩展名和内容类型，限制文件大小，生成服务端文件名，规范化目标路径，并存储在 Web 根目录之外。",
  },
};

document.addEventListener("DOMContentLoaded", init);

async function init() {
  bindEvents();
  try {
    const payload = await getJson("/api/state");
    if (payload.default_target) {
      els.target.value = payload.default_target;
      if (!payload.last_result) {
        setTimeout(() => els.scanButton.click(), 300);
      }
    }
    if (payload.last_result) {
      state.result = payload.last_result;
      render();
    }
    if (payload.agent_config) {
      loadAgentConfig(payload.agent_config);
    }
  } catch (error) {
    setStatus(error.message, true);
  }
}

function bindEvents() {
  els.form.addEventListener("submit", async (event) => {
    event.preventDefault();
    await scan();
  });
  els.browseButton.addEventListener("click", browseFolder);
  els.search.addEventListener("input", renderFindings);
  els.severity.addEventListener("change", renderFindings);
  els.agentButton.addEventListener("click", requestAgentReview);
  els.agentButtonAll.addEventListener("click", requestBatchReview);
  els.reportButton.addEventListener("click", writeReports);
  els.agentToggle.addEventListener("click", toggleAgentSection);
  els.agentFetchModels.addEventListener("click", fetchModels);
  els.agentSave.addEventListener("click", saveAgentConfig);
  els.agentClear.addEventListener("click", clearAgentConfig);
  document.querySelectorAll(".tab").forEach((button) => {
    button.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((item) => item.classList.remove("active"));
      document.querySelectorAll(".view").forEach((item) => item.classList.remove("active"));
      button.classList.add("active");
      document.querySelector(`#view-${button.dataset.view}`).classList.add("active");
    });
  });
  document.addEventListener("keydown", (e) => {
    if (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA" || e.target.tagName === "SELECT") return;
    if (e.key === "j" || e.key === "ArrowDown") { e.preventDefault(); navigateFinding(1); }
    if (e.key === "k" || e.key === "ArrowUp") { e.preventDefault(); navigateFinding(-1); }
    if (e.key === "r" && !e.ctrlKey && !e.metaKey) { e.preventDefault(); requestAgentReview(); }
    if (e.key === "Enter" && !e.ctrlKey && !e.metaKey) { e.preventDefault(); requestAgentReview(); }
  });
}

async function browseFolder() {
  els.browseButton.disabled = true;
  els.browseButton.textContent = "...";
  try {
    const payload = await postJson("/api/browse", {});
    if (payload.path) {
      els.target.value = payload.path;
    }
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    els.browseButton.disabled = false;
    els.browseButton.textContent = "浏览...";
  }
}

async function scan() {
  const target = els.target.value.trim();
  if (!target) {
    setStatus("请填写目标项目目录。", true);
    return;
  }
  setBusy(true);
  setStatus("正在扫描 Java 项目...");
  try {
    const payload = await postJson("/api/scan", { target });
    state.result = payload.result;
    state.selectedFinding = null;
    render();
    const highCount = state.result.findings.filter((item) => item.severity === "high").length;
    const mediumCount = state.result.findings.filter((item) => item.severity === "medium").length;
    const lowCount = state.result.findings.filter((item) => item.severity === "low").length;
    setStatus(`扫描完成：${state.result.findings.length} 个发现项（高 ${highCount} / 中 ${mediumCount} / 低 ${lowCount}），${state.result.routes.length} 条路由。`);
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    setBusy(false);
  }
}

function render() {
  const result = state.result;
  if (!result) {
    return;
  }
  const highCount = result.findings.filter((item) => item.severity === "high").length;
  const mediumCount = result.findings.filter((item) => item.severity === "medium").length;
  const lowCount = result.findings.filter((item) => item.severity === "low").length;
  els.metrics.files.textContent = result.project.java_files;
  els.metrics.routes.textContent = result.routes.length;
  els.metrics.findings.textContent = result.findings.length;
  els.metrics.high.textContent = highCount;
  els.metrics.medium.textContent = mediumCount;
  els.metrics.low.textContent = lowCount;
  renderFindings();
  renderRoutes();
  renderFiles();
  if (!state.selectedFinding && state.filteredFindings.length) {
    selectFinding(state.filteredFindings[0]);
  } else {
    clearDetail();
  }
}

function renderFindings() {
  const result = state.result;
  if (!result) {
    return;
  }
  const term = els.search.value.trim().toLowerCase();
  const severity = els.severity.value;
  const filtered = result.findings.filter((finding) => {
    if (severity && finding.severity !== severity) return false;
    if (!term) return true;
    return [
      finding.rule_id,
      finding.title,
      findingTitle(finding),
      finding.file,
      finding.message,
      findingMessage(finding),
      finding.evidence,
      finding.recommendation,
      findingRecommendation(finding),
      finding.cwe || "",
    ].join("\n").toLowerCase().includes(term);
  });
  state.filteredFindings = filtered;
  if (state.selectedFinding && !filtered.includes(state.selectedFinding)) {
    state.selectedFinding = null;
    clearDetail();
  }
  if (!filtered.length) {
    els.findingsList.className = "list empty";
    els.findingsList.textContent = "当前过滤条件下没有匹配的发现项。";
    return;
  }
  els.findingsList.className = "list";
  els.findingsList.innerHTML = "";
  filtered.forEach((finding, index) => {
    const card = document.createElement("article");
    card.className = `finding-card ${finding.severity}`;
    if (state.selectedFinding === finding) card.classList.add("active");
    card.innerHTML = `
      <div class="finding-top">
        <div class="finding-title">${escapeHtml(findingTitle(finding))}</div>
        <span class="badge ${finding.severity}">${escapeHtml(severityLabel(finding.severity))}</span>
      </div>
      <div class="finding-meta">${escapeHtml(finding.rule_id)} - ${escapeHtml(finding.file)}:${finding.line}:${finding.column}</div>
      <div class="finding-message">${escapeHtml(findingMessage(finding))}</div>
    `;
    card.addEventListener("click", () => selectFinding(finding));
    els.findingsList.appendChild(card);
  });
}

function renderRoutes() {
  const routes = state.result.routes || [];
  if (!routes.length) {
    els.routesTable.className = "table-wrap empty";
    els.routesTable.textContent = "未提取到路由。";
    return;
  }
  els.routesTable.className = "table-wrap";
  els.routesTable.innerHTML = `
    <table>
      <thead><tr><th>方法</th><th>路径</th><th>处理器</th><th>文件</th><th>安全注解</th></tr></thead>
      <tbody>
        ${routes.map((route) => `
          <tr>
            <td>${escapeHtml(route.http_methods.join(", "))}</td>
            <td><code>${escapeHtml(route.path)}</code></td>
            <td><code>${escapeHtml(route.controller)}.${escapeHtml(route.handler)}</code></td>
            <td><code>${escapeHtml(route.file)}:${route.line}</code></td>
            <td>${escapeHtml(route.security_annotations.join(", ") || "-")}</td>
          </tr>
        `).join("")}
      </tbody>
    </table>
  `;
}

function renderFiles() {
  const files = state.result.project.scanned_files || [];
  if (!files.length) {
    els.filesList.className = "list empty";
    els.filesList.textContent = "未扫描到 Java 文件。";
    return;
  }
  els.filesList.className = "list";
  els.filesList.innerHTML = "";
  files.forEach((file) => {
    const item = document.createElement("div");
    item.className = "file-card";
    item.innerHTML = `<code>${escapeHtml(file)}</code>`;
    els.filesList.appendChild(item);
  });
}

async function selectFinding(finding) {
  state.selectedFinding = finding;
  els.detailKicker.textContent = finding.rule_id;
  els.detailTitle.textContent = findingTitle(finding);
  els.detailMeta.innerHTML = `
    <div><strong>位置</strong> <code>${escapeHtml(finding.file)}:${finding.line}:${finding.column}</code></div>
    <div><strong>严重性</strong> ${escapeHtml(severityLabel(finding.severity))} · <strong>置信度</strong> ${escapeHtml(confidenceLabel(finding.confidence))}</div>
    <div><strong>证据</strong> <code>${escapeHtml(finding.evidence)}</code></div>
    <div><strong>修复建议</strong> ${escapeHtml(findingRecommendation(finding))}</div>
  `;
  els.agentButton.disabled = false;
  els.agentButtonAll.disabled = false;
  els.agentOutput.textContent = "尚未请求 Agent 复核。";
  renderFindings();
  await loadSource(finding);
}

async function loadSource(finding) {
  els.sourceContext.textContent = "正在加载源码上下文...";
  const query = new URLSearchParams({ file: finding.file, line: finding.line, radius: 80 });
  try {
    const payload = await getJson(`/api/source?${query.toString()}`);
    els.sourceContext.innerHTML = payload.lines.map((line) => {
      const text = `${String(line.number).padStart(5, " ")}: ${line.text}`;
      const escaped = escapeHtml(text);
      return line.number === finding.line ? `<span class="line-focus">${escaped}</span>` : escaped;
    }).join("\n");
  } catch (error) {
    els.sourceContext.textContent = error.message;
  }
}

function toggleAgentSection() {
  els.agentBody.classList.toggle("collapsed");
  els.agentToggle.textContent = els.agentBody.classList.contains("collapsed") ? "\u2228" : "\u2227";
}

function loadAgentConfig(config) {
  if (config.api_url) els.agentApiUrl.value = config.api_url;
  if (config.api_key) els.agentApiKey.value = config.api_key;
  if (config.timeout) els.agentTimeout.value = config.timeout;
  if (config.model) {
    populateModelOption(config.model);
  }
  updateAgentStatus();
}

function populateModelOption(modelId) {
  const existing = Array.from(els.agentModelSelect.options).find((opt) => opt.value === modelId);
  if (!existing) {
    const opt = document.createElement("option");
    opt.value = modelId;
    opt.textContent = modelId;
    els.agentModelSelect.appendChild(opt);
  }
  els.agentModelSelect.value = modelId;
  els.agentModelSelect.classList.remove("hidden");
}

function updateAgentStatus() {
  const url = els.agentApiUrl.value.trim();
  const key = els.agentApiKey.value.trim();
  if (!url || !key) {
    els.agentStatus.className = "agent-status warn";
    els.agentStatus.textContent = "未配置 API — 将使用离线复核。";
  } else {
    els.agentStatus.className = "agent-status";
    const model = els.agentModelSelect.value || els.agentModelSelect.options[1]?.textContent || "--";
    els.agentStatus.textContent = `已配置 ${model}，超时: ${els.agentTimeout.value || 90} 秒`;
  }
}

async function fetchModels() {
  const url = els.agentApiUrl.value.trim();
  const key = els.agentApiKey.value.trim();
  if (!url || !key) {
    setStatus("请先填写 API 地址和 API Key。", true);
    return;
  }
  els.agentFetchModels.disabled = true;
  els.agentFetchModels.textContent = "获取中...";
  try {
    const payload = await getJson("/api/agent/models");
    els.agentModelSelect.innerHTML = '<option value="">-- 请选择模型 --</option>';
    payload.models.forEach((modelId) => {
      const opt = document.createElement("option");
      opt.value = modelId;
      opt.textContent = modelId;
      els.agentModelSelect.appendChild(opt);
    });
    els.agentModelSelect.classList.remove("hidden");
    els.agentFetchModels.textContent = "刷新模型列表";
    setStatus(`获取到 ${payload.models.length} 个模型，请选择。`);
  } catch (error) {
    setStatus(error.message, true);
    els.agentFetchModels.textContent = "获取模型列表";
  } finally {
    els.agentFetchModels.disabled = false;
  }
}

async function saveAgentConfig() {
  const payload = {
    api_url: els.agentApiUrl.value.trim(),
    api_key: els.agentApiKey.value.trim(),
    model: els.agentModelSelect.value.trim(),
    timeout: parseInt(els.agentTimeout.value, 10) || 90,
  };
  els.agentSave.disabled = true;
  try {
    await postJson("/api/agent/config", payload);
    updateAgentStatus();
    setStatus("Agent 配置已保存。");
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    els.agentSave.disabled = false;
  }
}

async function clearAgentConfig() {
  els.agentApiUrl.value = "";
  els.agentApiKey.value = "";
  els.agentModelSelect.innerHTML = '<option value="">-- 请选择模型 --</option>';
  els.agentModelSelect.classList.add("hidden");
  els.agentTimeout.value = "90";
  els.agentFetchModels.textContent = "获取模型列表";
  try {
    await postJson("/api/agent/config", { api_url: "", api_key: "", model: "", timeout: 90 });
    updateAgentStatus();
    setStatus("Agent 配置已清除，将使用离线复核。");
  } catch (error) {
    setStatus(error.message, true);
  }
}

async function requestAgentReview() {
  if (!state.selectedFinding) return;
  els.agentButton.disabled = true;
  els.agentOutput.textContent = "";
  els.agentOutput.innerHTML = '<div class="stream-progress"><span class="spinner"></span> 正在准备...</div>';
  try {
    const response = await fetch("/api/agent/review/stream", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ finding: state.selectedFinding, radius: 80 }),
    });
    if (!response.ok) {
      const err = await response.json().catch(() => ({ error: response.statusText }));
      throw new Error(err.error || response.statusText);
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let outputHtml = "";
    let currentSegment = "";
    let hasSeparator = false;
    const progressEl = document.createElement("div");
    progressEl.className = "stream-progress";
    els.agentOutput.innerHTML = "";
    els.agentOutput.appendChild(progressEl);

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n");
      buffer = lines.pop() || "";
      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          const event = JSON.parse(line);
          switch (event.type) {
            case "status":
              progressEl.innerHTML = `<span class="spinner"></span> ${escapeHtml(event.message)}`;
              break;
            case "reading_file": {
              const fileDiv = document.createElement("div");
              fileDiv.className = "stream-file";
              fileDiv.textContent = `读取文件: ${event.file}`;
              els.agentOutput.appendChild(fileDiv);
              els.agentOutput.scrollTop = els.agentOutput.scrollHeight;
              break;
            }
            case "chunk":
              currentSegment += event.text;
              // Render complete code blocks immediately
              if (outputHtml !== renderMarkdownPartial(currentSegment)) {
                outputHtml = renderMarkdownPartial(currentSegment);
                if (els.agentOutput.lastChild !== progressEl || hasSeparator) {
                  renderStreamOutput(els.agentOutput, outputHtml);
                }
              }
              break;
            case "separator":
              hasSeparator = true;
              renderStreamOutput(els.agentOutput, outputHtml);
              currentSegment = "";
              outputHtml = "";
              break;
            case "done":
              if (progressEl.parentNode) progressEl.remove();
              if (currentSegment) {
                renderStreamOutput(els.agentOutput, outputHtml);
              }
              const statusMessage = event.files_read && event.files_read.length
                ? `Agent 复核完成，共读取 ${event.files_read.length} 个文件。`
                : "Agent 复核完成。";
              setStatus(statusMessage);
              break;
            case "error":
              if (progressEl.parentNode) progressEl.remove();
              setStatus(event.message, true);
              els.agentOutput.textContent += `\n\n[错误] ${event.message}`;
              break;
          }
        } catch (e) {
          // Ignore parse errors for partial lines
        }
      }
    }
  } catch (error) {
    setStatus(error.message, true);
    els.agentOutput.textContent = error.message;
  } finally {
    els.agentButton.disabled = false;
  }
}

async function requestBatchReview() {
  if (!state.result || !state.result.findings || !state.result.findings.length) {
    setStatus("请先扫描目标项目。", true);
    return;
  }
  const count = state.result.findings.length;
  if (!confirm(`将复核全部 ${count} 个发现项，这可能需要较长时间。是否继续？`)) return;

  els.agentButtonAll.disabled = true;
  els.agentButton.disabled = true;
  els.agentOutput.innerHTML = `<div class="stream-progress"><span class="spinner"></span> 正在复核全部 ${count} 个发现项...</div>`;
  setStatus(`正在复核全部 ${count} 个发现项...`);

  let fullReview = "";
  try {
    for (let i = 0; i < state.result.findings.length; i++) {
      const finding = state.result.findings[i];
      const statusPrefix = `(${i + 1}/${count})`;
      els.agentOutput.innerHTML += `<div class="stream-file">${statusPrefix} 复核中: ${escapeHtml(findingTitle(finding))}</div>`;
      els.agentOutput.scrollTop = els.agentOutput.scrollHeight;

      try {
        const response = await fetch("/api/agent/review/stream", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ finding, radius: 80 }),
        });
        if (!response.ok) throw new Error(response.statusText);
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
        }
        const events = buffer.split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
        let chunkText = "";
        for (const event of events) {
          if (event.type === "chunk") chunkText += event.text;
        }
        if (chunkText) {
          fullReview += `\n\n---\n### ${i + 1}. ${escapeHtml(findingTitle(finding))} (${escapeHtml(finding.severity)})\n\n${chunkText}`;
        } else {
          fullReview += `\n\n---\n### ${i + 1}. ${escapeHtml(findingTitle(finding))}\n\n(复核超时或无响应)`;
        }
      } catch (e) {
        fullReview += `\n\n---\n### ${i + 1}. ${escapeHtml(findingTitle(finding))}\n\n错误: ${e.message}`;
      }
    }
    els.agentOutput.innerHTML = renderMarkdownPartial(fullReview);
    setStatus(`复核完成：共 ${count} 个发现项。`);
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    els.agentButton.disabled = false;
    els.agentButtonAll.disabled = false;
  }
}

function renderStreamOutput(container, html) {
  const wrapper = container.querySelector(".stream-render") || document.createElement("div");
  wrapper.className = "stream-render";
  wrapper.innerHTML = html;
  if (!wrapper.parentNode) {
    container.appendChild(wrapper);
  }
  container.scrollTop = container.scrollHeight;
}

async function writeReports() {
  if (!state.result) {
    setStatus("请先扫描目标项目，再写出报告。", true);
    return;
  }
  els.reportButton.disabled = true;
  setStatus("正在写出报告...");
  try {
    const payload = await postJson("/api/report", { out: "reports", formats: ["html", "json", "sarif", "markdown"] });
    setStatus(`报告已写出：${payload.written.join(", ")}`);
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    els.reportButton.disabled = false;
  }
}

function clearDetail() {
  if (state.selectedFinding) return;
  els.detailKicker.textContent = "未选择";
  els.detailTitle.textContent = "选择一个发现项";
  els.detailMeta.textContent = "";
  els.sourceContext.textContent = "尚未加载源码。";
  els.agentOutput.textContent = "尚未请求 Agent 复核。";
  els.agentButton.disabled = true;
  els.agentButtonAll.disabled = !state.result;
}

function navigateFinding(direction) {
  if (!state.filteredFindings.length) return;
  const currentIdx = state.filteredFindings.indexOf(state.selectedFinding);
  let nextIdx = currentIdx + direction;
  if (nextIdx < 0) nextIdx = state.filteredFindings.length - 1;
  if (nextIdx >= state.filteredFindings.length) nextIdx = 0;
  selectFinding(state.filteredFindings[nextIdx]);
  // Scroll into view
  const cards = els.findingsList.querySelectorAll(".finding-card");
  if (cards[nextIdx]) cards[nextIdx].scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function setBusy(busy) {
  els.scanButton.disabled = busy;
  els.scanButton.textContent = busy ? "扫描中..." : "扫描";
}

function findingText(finding) {
  return FINDING_TEXT[finding.rule_id] || {};
}

function findingTitle(finding) {
  return findingText(finding).title || finding.title;
}

function findingMessage(finding) {
  return findingText(finding).message || finding.message;
}

function findingRecommendation(finding) {
  return findingText(finding).recommendation || finding.recommendation;
}

function severityLabel(value) {
  return SEVERITY_LABELS[value] || value || "-";
}

function confidenceLabel(value) {
  return CONFIDENCE_LABELS[value] || value || "-";
}

function formatOfflineReview(review) {
  const context = review.context || {};
  const finding = context.finding || state.selectedFinding || {};
  const routes = context.related_routes || [];
  const routeHint = routes.length
    ? routes.map((route) => `${(route.http_methods || []).join(", ")} ${route.path || ""}`).join("\n")
    : "未在该文件附近提取到 Spring 路由。";
  return [
    "离线复核",
    "",
    `- 规则：${finding.rule_id || "-"}`,
    `- 位置：${finding.file || "-"}:${finding.line || "-"}:${finding.column || "-"}`,
    `- 路由上下文：${routeHint}`,
    `- 研判：${findingMessage(finding)} 请确认入口鉴权、请求参数是否可控，以及现有白名单、规范化或加固逻辑是否已消除风险。`,
    `- 修复方向：${findingRecommendation(finding)}`,
    "- 下一步：配置 JAVASECATLAS_AGENT_CMD 后，可以把该发现项和源码上下文发送给本地或远程 Agent 复核。",
  ].join("\n");
}

function setStatus(message, error = false) {
  els.status.textContent = message;
  els.status.classList.toggle("error", error);
}

async function getJson(url) {
  const response = await fetch(url);
  const payload = await response.json();
  if (!response.ok || payload.ok === false) {
    throw new Error(payload.error || response.statusText);
  }
  return payload;
}

async function postJson(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const payload = await response.json();
  if (!response.ok || payload.ok === false) {
    throw new Error(payload.error || response.statusText);
  }
  return payload;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function renderMarkdownPartial(text) {
  let html = text;
  // Code blocks (fenced)
  html = html.replace(/```(\w*)\n([\s\S]*?)```/g, (_, lang, code) => {
    return `<pre class="md-code"><code class="language-${escapeHtml(lang)}">${escapeHtml(code.trimEnd())}</code></pre>`;
  });
  // Inline code
  html = html.replace(/`([^`]+)`/g, "<code>$1</code>");
  // Bold
  html = html.replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>");
  // Italic
  html = html.replace(/\*(.+?)\*/g, "<em>$1</em>");
  // Headings
  html = html.replace(/^#### (.+)$/gm, "<h4>$1</h4>");
  html = html.replace(/^### (.+)$/gm, "<h3>$1</h3>");
  html = html.replace(/^## (.+)$/gm, "<h2>$1</h2>");
  html = html.replace(/^# (.+)$/gm, "<h1>$1</h1>");
  // Unordered lists
  html = html.replace(/^- (.+)$/gm, "<li>$1</li>");
  html = html.replace(/(<li>[\s\S]*?<\/li>)/g, (match) => {
    if (!match.includes("\n")) return match;
    return `<ul>${match}</ul>`;
  });
  // Ordered lists
  html = html.replace(/^\d+\. (.+)$/gm, "<li>$1</li>");
  // Horizontal rules
  html = html.replace(/^---$/gm, "<hr>");
  // Line breaks — blank lines to paragraphs
  const paragraphs = html.split(/\n\n+/);
  html = paragraphs.map((p) => {
    const trimmed = p.trim();
    if (!trimmed) return "";
    if (/^<(h[1-4]|ul|ol|hr|pre|div)/.test(trimmed)) return trimmed;
    return `<p>${trimmed.replace(/\n/g, "<br>")}</p>`;
  }).join("\n");
  return html;
}
"""
