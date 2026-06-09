from __future__ import annotations

import json
import os
import subprocess
import urllib.request
import urllib.error
from pathlib import Path
from typing import Any

from .models import Finding, Route, SecurityAnnotation
from .triage import triage_note


AGENT_COMMAND_ENV = "JAVASECATLAS_AGENT_CMD"
AGENT_TIMEOUT_ENV = "JAVASECATLAS_AGENT_TIMEOUT"
AGENT_API_URL_ENV = "JAVASECATLAS_API_URL"
AGENT_API_KEY_ENV = "JAVASECATLAS_API_KEY"
AGENT_MODEL_ENV = "JAVASECATLAS_MODEL"
DEFAULT_CONTEXT_RADIUS = 80
DEFAULT_AGENT_TIMEOUT_SECONDS = 90
DEFAULT_MODEL = "gpt-4o"
FILE_HEADER_LINES = 40


def read_source_context(
    root: Path,
    relative_file: str,
    line: int,
    radius: int = DEFAULT_CONTEXT_RADIUS,
) -> dict[str, Any]:
    """Read source lines around the finding, plus file header for package/import/class context."""
    root = root.resolve()
    source_path = (root / relative_file).resolve()
    try:
        source_path.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"file is outside target root: {relative_file}") from exc

    if not source_path.exists() or not source_path.is_file():
        raise FileNotFoundError(f"source file not found: {relative_file}")

    lines = source_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    total = len(lines)

    # Collect ranges: file header + surrounding window
    header_start, header_end = 1, min(total, FILE_HEADER_LINES)
    around_start = max(1, line - radius)
    around_end = min(total, line + radius)

    # Expand around range to catch nearby annotations
    for i in range(max(1, line - 5), min(total, line + 5)):
        stripped = lines[i - 1].strip()
        if stripped.startswith("@"):
            around_start = min(around_start, i)
            around_end = max(around_end, i)

    # Merge header into the window if they overlap or are close
    merged_start = min(header_start, around_start)
    merged_end = max(header_end, around_end)

    # Build output with a gap marker between header and body
    result_lines: list[dict[str, Any]] = []
    gap_inserted = False
    for number in range(merged_start, merged_end + 1):
        # Insert a visual gap between header section and finding area
        if not gap_inserted and number > header_end + 2 and number < around_start - 2:
            result_lines.append({"number": 0, "text": "// ... (omitted lines) ..."})
            gap_inserted = True
            continue
        if number > header_end + 2 and number < around_start - 2:
            continue
        result_lines.append({"number": number, "text": lines[number - 1]})

    return {
        "file": relative_file,
        "absolute_path": str(source_path),
        "focus_line": line,
        "start_line": merged_start,
        "end_line": merged_end,
        "lines": result_lines,
    }


def review_finding(
    *,
    root: Path,
    finding: Finding | dict[str, Any],
    routes: list[Route] | list[dict[str, Any]] | None = None,
    security_annotations: list[SecurityAnnotation] | list[dict[str, Any]] | None = None,
    radius: int = DEFAULT_CONTEXT_RADIUS,
    agent_command: str | None = None,
    agent_timeout: int | None = None,
    api_url: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    scanned_files: list[str] | None = None,
) -> dict[str, Any]:
    finding_dict = _as_dict(finding)
    line = int(finding_dict.get("line") or 1)
    source = read_source_context(root, str(finding_dict["file"]), line, radius=radius)
    related_routes = _related_routes(finding_dict, routes or [])
    related_security = _related_security(finding_dict, security_annotations or [])

    payload = {
        "tool": "JavaSecAtlas",
        "target_root": str(root.resolve()),
        "finding": finding_dict,
        "source_context": source,
        "related_routes": related_routes,
        "related_security_annotations": related_security,
        "offline_triage": triage_note(_finding_from_dict(finding_dict)),
        "scanned_files": scanned_files or [],
        "review_goals": [
            "Decide whether request-controlled data can reach the sink.",
            "List false-positive reasons to check before reporting.",
            "Identify exploit preconditions and missing evidence.",
            "Suggest the smallest useful fix and regression test.",
        ],
    }

    # Priority: API config > command line > offline
    effective_url = (api_url or os.environ.get(AGENT_API_URL_ENV, "")).strip()
    effective_key = (api_key or os.environ.get(AGENT_API_KEY_ENV, "")).strip()
    effective_model = (model or os.environ.get(AGENT_MODEL_ENV, "")).strip() or DEFAULT_MODEL

    if effective_url and effective_key:
        return _api_review(effective_url, effective_key, effective_model, payload, root, timeout=agent_timeout)

    command = (agent_command or os.environ.get(AGENT_COMMAND_ENV, "")).strip()
    if command:
        return _command_review(command, payload, timeout=agent_timeout)

    return _offline_review(payload)


def build_agent_prompt(payload: dict[str, Any]) -> str:
    finding = payload["finding"]
    source_lines = "\n".join(
        f"{item['number']:>5}: {item['text']}"
        for item in payload["source_context"]["lines"]
    )
    routes = "\n".join(
        f"- {', '.join(route.get('http_methods', []))} {route.get('path')} "
        f"-> {route.get('controller')}.{route.get('handler')} "
        f"({route.get('file')}:{route.get('line')})"
        for route in payload.get("related_routes", [])
    )
    if not routes:
        routes = "- No nearby route was extracted for this file."

    available_files = "\n".join(
        f"- {f}"
        for f in payload.get("scanned_files", [])
    )
    if not available_files:
        available_files = "- (none)"

    return f"""请对以下 JavaSecAtlas 发现项进行安全复核。

## 发现项概要
- 规则 ID：{finding.get("rule_id")}
- 标题：{finding.get("title")}
- 严重性：{finding.get("severity")}
- 置信度：{finding.get("confidence")}
- 位置：{finding.get("file")}:{finding.get("line")}:{finding.get("column")}
- 说明：{finding.get("message")}
- 证据：{finding.get("evidence")}
- 修复建议：{finding.get("recommendation")}

## 关联路由
{routes}

## 源码上下文
```java
{source_lines}
```

## 可读取的项目文件
如需查看其他文件的源码，在回复中单独一行写入 `[FILE:相对路径]` 即可获取该文件内容，
例如：`[FILE:src/main/java/com/example/UserService.java]`。
可读取的文件列表：
{available_files}

请根据上述信息进行深度安全复核，使用中文输出结构化复核报告。"""


def list_models(api_url: str, api_key: str, timeout: int = 30) -> list[str]:
    """Fetch available model IDs from an OpenAI-compatible /models endpoint."""
    url = api_url.rstrip("/") + "/models"
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            data = json.loads(raw)
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = f": {exc.read().decode('utf-8', errors='ignore')[:200]}"
        except Exception:
            pass
        raise RuntimeError(f"API returned {exc.code} {exc.reason}{detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid JSON response from API") from exc
    except Exception as exc:
        msg = str(exc) or type(exc).__name__
        raise RuntimeError(f"Failed to fetch models: {msg}") from exc

    model_ids: list[str] = []
    for entry in data.get("data", []):
        mid = (entry.get("id") or "").strip()
        if mid:
            model_ids.append(mid)
    if not model_ids:
        raise RuntimeError("API returned no models. Check your API URL and key.")
    return sorted(model_ids)


def read_file_content(root: Path, relative_path: str) -> str | None:
    """Read a file from the project root, returning its content or None if not found/safe."""
    try:
        full = (root / relative_path).resolve()
        full.relative_to(root.resolve())
    except (ValueError, OSError):
        return None
    if not full.is_file():
        return None
    try:
        return full.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def _parse_file_requests(text: str) -> list[str]:
    """Extract [FILE:path] tags from agent response text."""
    import re
    return re.findall(r"\[FILE:(.*?)\]", text)


def _call_chat_api(
    api_url: str,
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    timeout: int,
) -> str:
    """Send a chat completion request and return the assistant's text response."""
    body = {
        "model": model,
        "messages": messages,
        "temperature": 0.3,
        "max_tokens": 2048,
    }
    req = urllib.request.Request(
        api_url.rstrip("/") + "/chat/completions",
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        data = json.loads(raw)
    return data["choices"][0]["message"]["content"].strip()


def _call_chat_api_streaming(
    api_url: str,
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    timeout: int,
) -> list[str]:
    """Send a streaming chat request, yield text chunks."""
    body = {
        "model": model,
        "messages": messages,
        "temperature": 0.3,
        "max_tokens": 2048,
        "stream": True,
    }
    req = urllib.request.Request(
        api_url.rstrip("/") + "/chat/completions",
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    chunks: list[str] = []
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        for line_bytes in resp:
            line = line_bytes.decode("utf-8", errors="ignore").strip()
            if not line or not line.startswith("data: "):
                continue
            data_str = line[6:]
            if data_str == "[DONE]":
                break
            try:
                data = json.loads(data_str)
                delta = data["choices"][0].get("delta", {})
                content = delta.get("content", "")
                if content:
                    chunks.append(content)
            except (json.JSONDecodeError, KeyError, IndexError):
                continue
    return chunks


def review_finding_stream(
    *,
    root: Path,
    finding: Finding | dict[str, Any],
    routes: list[Route] | list[dict[str, Any]] | None = None,
    security_annotations: list[SecurityAnnotation] | list[dict[str, Any]] | None = None,
    radius: int = DEFAULT_CONTEXT_RADIUS,
    api_url: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    agent_timeout: int | None = None,
    scanned_files: list[str] | None = None,
    max_turns: int = 5,
):
    """Generator that yields progress events for streaming agent review."""
    finding_dict = _as_dict(finding)
    line = int(finding_dict.get("line") or 1)
    source = read_source_context(root, str(finding_dict["file"]), line, radius=radius)
    related_routes = _related_routes(finding_dict, routes or [])
    related_security = _related_security(finding_dict, security_annotations or [])

    payload = {
        "finding": finding_dict,
        "source_context": source,
        "related_routes": related_routes,
        "related_security_annotations": related_security,
        "scanned_files": scanned_files or [],
    }

    effective_url = (api_url or os.environ.get(AGENT_API_URL_ENV, "")).strip()
    effective_key = (api_key or os.environ.get(AGENT_API_KEY_ENV, "")).strip()
    effective_model = (model or os.environ.get(AGENT_MODEL_ENV, "")).strip() or DEFAULT_MODEL
    effective_timeout = agent_timeout if agent_timeout is not None else _agent_timeout()

    if not effective_url or not effective_key:
        offline_payload = {
            **payload,
            "offline_triage": triage_note(_finding_from_dict(finding_dict)),
        }
        offline = _offline_review(offline_payload)
        yield {"type": "status", "message": "未配置 API，生成离线复核记录..."}
        yield {"type": "chunk", "text": offline["review"]}
        yield {"type": "done", "files_read": [], "turns": 1, "mode": "offline"}
        return

    prompt = build_agent_payload(payload)
    files = payload.get("scanned_files", [])

    system_msg = (
        "你是一名资深 Java 安全审计专家。"
        "请对提供的安全发现进行深度复核，始终使用中文回复。\n\n"
        "## 输出格式\n"
        "请使用以下 Markdown 结构输出复核报告：\n"
        "1. **可达性分析** — 请求参数能否到达 sink 点？入口是否有鉴权？\n"
        "2. **攻击利用条件** — 利用漏洞需要哪些前置条件？\n"
        "3. **误报排除** — 是否存在白名单、规范化、沙箱等加固措施？\n"
        "4. **修复方案** — 给出最小可行修复，包含代码片段。\n"
        "5. **回归测试** — 提供一个简单的验证思路或用例。\n\n"
        "## 文件读取\n"
        "如需查看其他文件的源码，在回复中使用 `[FILE:相对路径]` 格式请求。\n\n"
        "## 原则\n"
        "- 不要重复已有的 triage note，基于源码做更深层判断。\n"
        "- 信息不足时先请求相关文件。\n"
        "- 修复方案要具体可落地。\n"
        "- 代码片段使用 Java 语法。"
    )

    messages: list[dict[str, str]] = [
        {"role": "system", "content": system_msg},
        {"role": "user", "content": prompt},
    ]

    read_files: set[str] = set()
    all_chunks: list[str] = []

    for turn in range(max_turns):
        if turn == 0:
            yield {"type": "status", "message": "正在调用 AI 进行安全分析..."}
        else:
            yield {"type": "status", "message": f"已读取文件，继续分析...（第 {turn + 1} 轮）"}

        try:
            chunks = _call_chat_api_streaming(effective_url, effective_key, effective_model, messages, effective_timeout)
        except Exception as exc:
            yield {"type": "error", "message": str(exc)}
            return

        full_text = "".join(chunks)
        # Stream individual chunks for real-time display
        for chunk in chunks:
            yield {"type": "chunk", "text": chunk}
        all_chunks.append(full_text)

        # Check for file read requests
        file_requests = _parse_file_requests(full_text)
        new_files = [f for f in file_requests if f not in read_files and f in files]

        if not new_files:
            break

        # Read requested files
        yield {"type": "separator"}
        file_contents: list[str] = []
        for file_path in new_files:
            yield {"type": "reading_file", "file": file_path}
            content = read_file_content(root, file_path)
            read_files.add(file_path)
            if content:
                # Stream the file content as chunks
                yield {"type": "chunk", "text": f"\n\n## {file_path}\n```java\n"}
                # Split file into lines and stream in batches for smooth display
                file_lines = content.splitlines()
                for batch_start in range(0, len(file_lines), 30):
                    batch = "\n".join(file_lines[batch_start:batch_start + 30])
                    yield {"type": "chunk", "text": batch + "\n"}
                yield {"type": "chunk", "text": "```\n"}
                file_contents.append(f"## {file_path}\n```java\n{content}\n```")
            else:
                yield {"type": "chunk", "text": f"\n（文件不存在或无法读取：{file_path}）\n"}
                file_contents.append(f"## {file_path}\n（文件不存在或无法读取）")

        messages.append({"role": "assistant", "content": full_text})
        messages.append({"role": "user", "content": "已读取以下文件，请继续你的复核分析：\n\n" + "\n\n".join(file_contents)})

    yield {"type": "done", "files_read": sorted(read_files), "turns": len(all_chunks)}


def build_agent_payload(payload: dict[str, Any]) -> str:
    """Build the user prompt from the review payload (without offline_triage context)."""
    finding = payload["finding"]
    source_lines = "\n".join(
        f"{item['number']:>5}: {item['text']}"
        for item in payload["source_context"]["lines"]
    )
    routes = "\n".join(
        f"- {', '.join(route.get('http_methods', []))} {route.get('path')} "
        f"-> {route.get('controller')}.{route.get('handler')} "
        f"({route.get('file')}:{route.get('line')})"
        for route in payload.get("related_routes", [])
    )
    if not routes:
        routes = "- 未提取到关联路由。"

    available_files = "\n".join(
        f"- {f}"
        for f in payload.get("scanned_files", [])
    )
    if not available_files:
        available_files = "- (无)"

    return f"""请对以下 JavaSecAtlas 发现项进行安全复核。

## 发现项概要
- 规则 ID：{finding.get("rule_id")}
- 标题：{finding.get("title")}
- 严重性：{finding.get("severity")}
- 置信度：{finding.get("confidence")}
- 位置：{finding.get("file")}:{finding.get("line")}:{finding.get("column")}
- 说明：{finding.get("message")}
- 证据：{finding.get("evidence")}
- 修复建议：{finding.get("recommendation")}

## 关联路由
{routes}

## 源码上下文
```java
{source_lines}
```

## 可读取的项目文件
如需查看其他文件的源码，在回复中写入 `[FILE:相对路径]` 即可。
{available_files}

请根据上述信息进行深度安全复核，使用中文输出结构化复核报告。"""


def _api_review(
    api_url: str,
    api_key: str,
    model: str,
    payload: dict[str, Any],
    root: Path,
    timeout: int | None = None,
    max_turns: int = 5,
) -> dict[str, Any]:
    effective_timeout = timeout if timeout is not None else _agent_timeout()
    prompt = build_agent_prompt(payload)
    scanned_files = payload.get("scanned_files", [])

    system_msg = (
        "你是一名资深 Java 安全审计专家。"
        "请对提供的安全发现进行深度复核，始终使用中文回复。\n\n"
        "## 输出格式\n"
        "请使用以下 Markdown 结构输出复核报告：\n"
        "1. **可达性分析** — 请求参数能否到达 sink 点？入口是否有鉴权？\n"
        "2. **攻击利用条件** — 利用漏洞需要哪些前置条件？\n"
        "3. **误报排除** — 是否存在白名单、规范化、沙箱等加固措施？如果有请指出具体代码位置和逻辑。\n"
        "4. **修复方案** — 给出最小可行修复，包含代码片段。\n"
        "5. **回归测试** — 提供一个简单的验证思路或用例。\n\n"
        "## 文件读取\n"
        "在提示词末尾提供了可读取的项目文件列表。如果你需要查看其他文件的源码来完成复核，"
        "请在回复中单独一行写入 `[FILE:相对路径]`，系统会自动返回该文件内容。"
        "例如：`[FILE:src/main/java/com/example/UserService.java]`。"
        "你可以在回复末尾同时请求多个文件，每个文件一行。"
        "收到文件内容后请继续你的复核分析。\n\n"
        "## 原则\n"
        "- 不要重复资料中已有的 triage note，而是基于源码上下文做更深层的判断。\n"
        "- 如果信息不足以确认漏洞，先尝试读取相关文件获取更多信息。\n"
        "- 修复方案要具体、可落地，不要给出泛泛的建议。\n"
        "- 代码片段使用 Java 语法。"
    )

    messages: list[dict[str, str]] = [
        {"role": "system", "content": system_msg},
        {"role": "user", "content": prompt},
    ]

    all_responses: list[str] = []
    read_files: set[str] = set()

    for turn in range(max_turns):
        try:
            response_text = _call_chat_api(api_url, api_key, model, messages, effective_timeout)
        except urllib.error.HTTPError as exc:
            fallback = _offline_review(payload)
            fallback.update({
                "mode": "api-error",
                "configured": True,
                "api_url": api_url,
                "model": model,
                "error": f"API error {exc.code}: {exc.reason}",
            })
            return fallback
        except urllib.error.URLError as exc:
            fallback = _offline_review(payload)
            fallback.update({
                "mode": "api-error",
                "configured": True,
                "api_url": api_url,
                "model": model,
                "error": f"Network error: {exc.reason}",
            })
            return fallback
        except (json.JSONDecodeError, KeyError, IndexError) as exc:
            fallback = _offline_review(payload)
            fallback.update({
                "mode": "api-error",
                "configured": True,
                "api_url": api_url,
                "model": model,
                "error": f"API response parsing error: {exc}",
            })
            return fallback

        all_responses.append(response_text)

        # Check for file read requests
        file_requests = _parse_file_requests(response_text)
        new_files = [f for f in file_requests if f not in read_files and f in scanned_files]

        if not new_files:
            # No valid new file requests → final answer
            break

        # Read requested files and feed back
        file_contents: list[str] = []
        for file_path in new_files:
            content = read_file_content(root, file_path)
            read_files.add(file_path)
            if content:
                file_contents.append(f"## {file_path}\n```java\n{content}\n```")
            else:
                file_contents.append(f"## {file_path}\n（文件不存在或无法读取）")

        follow_up = "已读取以下文件，请继续你的复核分析：\n\n" + "\n\n".join(file_contents)
        messages.append({"role": "assistant", "content": response_text})
        messages.append({"role": "user", "content": follow_up})

    final_review = "\n\n".join(all_responses)
    return {
        "mode": "api",
        "configured": True,
        "api_url": api_url,
        "model": model,
        "review": final_review,
        "files_read": sorted(read_files),
        "turns": len(all_responses),
        "context": payload,
    }


def _command_review(command: str, payload: dict[str, Any], timeout: int | None = None) -> dict[str, Any]:
    effective_timeout = timeout if timeout is not None else _agent_timeout()
    command_payload = {
        "prompt": build_agent_prompt(payload),
        "context": payload,
        "expected_output": {
            "review": "Markdown or plain-text audit note",
            "verdict": "needs-review | likely-true-positive | likely-false-positive",
            "confidence": "low | medium | high",
        },
    }
    try:
        completed = subprocess.run(
            command,
            input=json.dumps(command_payload, ensure_ascii=False),
            capture_output=True,
            text=True,
            shell=True,
            timeout=effective_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        fallback = _offline_review(payload)
        fallback.update(
            {
                "mode": "external-timeout",
                "configured": True,
                "command": command,
                "error": f"Agent command timed out after {effective_timeout} seconds.",
            }
        )
        return fallback
    except OSError as exc:
        fallback = _offline_review(payload)
        fallback.update(
            {
                "mode": "external-error",
                "configured": True,
                "command": command,
                "error": str(exc),
            }
        )
        return fallback

    stdout = completed.stdout.strip()
    stderr = completed.stderr.strip()
    review_text = stdout
    parsed: dict[str, Any] | None = None
    if stdout:
        try:
            parsed = json.loads(stdout)
            review_text = str(parsed.get("review") or parsed.get("message") or stdout)
        except json.JSONDecodeError:
            parsed = None

    if completed.returncode != 0:
        fallback = _offline_review(payload)
        fallback.update(
            {
                "mode": "external-error",
                "configured": True,
                "command": command,
                "exit_code": completed.returncode,
                "stderr": stderr,
                "agent_output": stdout,
                "error": "Agent command returned a non-zero exit code.",
            }
        )
        return fallback

    return {
        "mode": "external",
        "configured": True,
        "command": command,
        "exit_code": completed.returncode,
        "review": review_text or "Agent command completed without output.",
        "parsed": parsed,
        "stderr": stderr,
        "context": payload,
    }


def _offline_review(payload: dict[str, Any]) -> dict[str, Any]:
    finding = payload["finding"]
    related_routes = payload.get("related_routes", [])
    route_hint = (
        "; ".join(
            f"{', '.join(route.get('http_methods', []))} {route.get('path')}"
            for route in related_routes
        )
        if related_routes
        else "No nearby Spring route was extracted for this finding."
    )
    review = "\n".join(
        [
            "Offline review",
            "",
            f"- Rule: {finding.get('rule_id')}",
            f"- Location: {finding.get('file')}:{finding.get('line')}:{finding.get('column')}",
            f"- Route context: {route_hint}",
            f"- Triage: {payload['offline_triage']}",
            f"- Fix direction: {finding.get('recommendation')}",
            "- Next step: configure JAVASECATLAS_AGENT_CMD to send this finding and code context to a local or remote review agent.",
        ]
    )
    return {
        "mode": "offline",
        "configured": False,
        "review": review,
        "context": payload,
    }


def _related_routes(
    finding: dict[str, Any], routes: list[Route] | list[dict[str, Any]]
) -> list[dict[str, Any]]:
    same_file = [
        _as_dict(route)
        for route in routes
        if _as_dict(route).get("file") == finding.get("file")
    ]
    if not same_file:
        return []

    finding_line = int(finding.get("line") or 1)
    prior = [
        route
        for route in same_file
        if int(route.get("line") or 0) <= finding_line
    ]
    if prior:
        nearest = max(prior, key=lambda route: int(route.get("line") or 0))
        return [nearest]
    return same_file[:3]


def _related_security(
    finding: dict[str, Any],
    security_annotations: list[SecurityAnnotation] | list[dict[str, Any]],
) -> list[dict[str, Any]]:
    finding_line = int(finding.get("line") or 1)
    candidates = [
        _as_dict(item)
        for item in security_annotations
        if _as_dict(item).get("file") == finding.get("file")
    ]
    candidates.sort(key=lambda item: abs(int(item.get("line") or 0) - finding_line))
    return candidates[:5]


def _as_dict(value: Any) -> dict[str, Any]:
    if hasattr(value, "__dataclass_fields__"):
        return {
            field: getattr(value, field)
            for field in value.__dataclass_fields__.keys()
        }
    return dict(value)


def _finding_from_dict(data: dict[str, Any]) -> Finding:
    return Finding(
        rule_id=str(data.get("rule_id", "")),
        title=str(data.get("title", "")),
        severity=str(data.get("severity", "medium")),
        confidence=str(data.get("confidence", "medium")),
        file=str(data.get("file", "")),
        line=int(data.get("line") or 1),
        column=int(data.get("column") or 1),
        message=str(data.get("message", "")),
        evidence=str(data.get("evidence", "")),
        recommendation=str(data.get("recommendation", "")),
        cwe=data.get("cwe"),
        tags=list(data.get("tags") or []),
        references=list(data.get("references") or []),
    )


def _agent_timeout() -> int:
    raw = os.environ.get(AGENT_TIMEOUT_ENV, "").strip()
    if not raw:
        return DEFAULT_AGENT_TIMEOUT_SECONDS
    try:
        return max(1, int(raw))
    except ValueError:
        return DEFAULT_AGENT_TIMEOUT_SECONDS
