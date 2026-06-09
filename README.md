# JavaSecAtlas

JavaSecAtlas 是一个轻量级 Java 安全审计工作区，用于攻击面提取、启发式 SAST 规则扫描、浏览器辅助研判、AI 驱动 Agent 复核以及报告生成。

它面向 Java/Spring 代码审计流程：审计人员可以在深入人工分析前，先快速获得暴露路由、安全注解、可疑 sink、源码上下文和 AI 辅助研判。

> 当前状态：`v1.2.0`。本项目定位为 Java/Spring 审计工作台：内置启发式规则用于审计准备，外部 SARIF 导入用于汇总 Semgrep、CodeQL 等工具结果。不声称替代 Semgrep、CodeQL、Fortify 或完整污点分析平台，也不直接确认漏洞可利用性。

## 当前可验证状态

| 项目 | 状态 |
|---|---|
| 版本 | `v1.2.0` |
| 运行方式 | Windows 一键启动、CLI、Python module |
| Demo 目标 | `examples/spring-vuln-demo` |
| Demo 扫描结果 | 2 个 Java 文件、5 个 Spring 路由、14 条 findings |
| 报告格式 | JSON、Markdown、HTML、SARIF |
| 测试 | `python -m unittest discover -s tests`，7 个测试通过 |
| 当前定位 | 轻量级审计工作区 / 规则原型 / AI 辅助复核流程 |

## 展示材料

- [Demo 扫描结果](docs/demo-results.md)
- [项目简介卡片](docs/project-brief.md)
- [5 分钟项目讲解](docs/project-walkthrough.md)
- [v1.2.0 Release Notes](docs/release-v1.2.0.md)
- [截图说明](docs/assets/README.md)

## 截图

### 审计工作台概览

![JavaSecAtlas GUI overview](docs/assets/gui-overview.png)

### V1.2 SARIF 导入报告

![SARIF report](docs/assets/sarif-report.png)

## 功能概览

- 识别 Maven、Gradle 等 Java 项目元数据。
- 提取 Spring 路由映射，包括 `@RequestMapping`、`@GetMapping`、`@PostMapping`、`@PutMapping`、`@DeleteMapping` 和 `@PatchMapping`。
- 提取常见鉴权注解，包括 Shiro `@RequiresPermissions`、Shiro `@RequiresRoles`、Spring Security `@PreAuthorize`、`@Secured` 和 `@RolesAllowed`。
- 内置 Java 安全规则：SSRF、XXE、SpEL 注入、路径穿越、不安全文件上传。
- 生成 JSON、Markdown、HTML 和 SARIF 报告。
- 导入 Semgrep / CodeQL SARIF 2.1.0 结果，并与 JavaSecAtlas 原生 findings 合并到同一套 JSON、Markdown、HTML、SARIF 报告中。
- 提供本地浏览器 GUI，支持一键启动、文件夹浏览选择、严重性分色指标、键盘快捷键导航、实时流式输出。
- 内置 AI Agent 复核，支持任意 OpenAI 兼容 API，直接在 GUI 中配置。
- Agent 可在复核过程中按需读取项目中任意源码文件（多轮工具调用）。
- 支持一键复核全部发现项。
- 会话持久化 — 自动保存 API 配置、模型和上次目标目录，重启后恢复。
- 内置一个存在漏洞的 Spring demo 项目，便于冒烟测试。

## 快速开始

### 一键启动 (Windows)

双击项目根目录下的 `launch.bat`，或在终端中运行：

```powershell
.\launch.ps1           # GUI 审计工作台（使用 demo 目标）
.\launch.ps1 scan      # CLI 扫描器（使用 demo 目标）
```

使用自定义目标：

```powershell
.\launch.ps1 gui --target C:\path\to\spring-app
.\launch.ps1 scan --target C:\path\to\spring-app --out audit-output --format all
```

### 手动启动

启动本地审计工作台：

```powershell
python -m pip install -e .
python -m javasecatlas gui --target examples/spring-vuln-demo
```

不安装包也可以运行：

```powershell
$env:PYTHONPATH="src"
python -m javasecatlas gui --target examples/spring-vuln-demo
```

GUI 默认运行在 `http://127.0.0.1:8765/`，启动后自动扫描目标项目。

运行 CLI 扫描器：

```powershell
python -m javasecatlas scan --target examples/spring-vuln-demo --out reports --format all
```

不安装包也可以运行：

```powershell
$env:PYTHONPATH="src"
python -m javasecatlas scan --target examples/spring-vuln-demo --out reports --format all
```

生成的报告：

```text
reports/
  javasecatlas-report.json
  javasecatlas-report.md
  javasecatlas-report.html
  javasecatlas-report.sarif
```

## GUI 工作台

截图保存在 `docs/assets/`。

- `docs/assets/gui-overview.png`：GUI 首页和扫描概览。
- `docs/assets/sarif-report.png`：V1.2 外部 SARIF 导入后的报告 finding。

### 键盘快捷键

| 按键 | 操作 |
|------|------|
| `j` / `↓` | 下一个发现项 |
| `k` / `↑` | 上一个发现项 |
| `r` / `Enter` | 触发 Agent 复核 |

### 目标选择

点击目标输入框旁的 **浏览...** 按钮，弹出系统原生文件夹选择器，无需手动输入绝对路径。

### 指标面板

严重性分色统计：**高**（红色）、**中**（橙色）、**低**（蓝色），一目了然。

### 会话持久化

API 配置、模型、超时和上次目标目录自动保存至 `.javasecatlas_session.json`，下次启动自动恢复。

## 示例输出

内置 demo 故意包含五类 findings：

- `java.ssrf.network-sink`
- `java.xxe.insecure-parser`
- `java.spel.expression-injection`
- `java.path-traversal.filesystem-sink`
- `java.file-upload.unsafe-write`

每个 finding 包含：

- Rule ID。
- 严重性和置信度。
- 文件、行号和列号。
- 证据行。
- Triage note。
- 修复建议。
- 适用时的 CWE 映射。

## CLI

```text
python -m javasecatlas gui --target <project-dir>
python -m javasecatlas scan --target <project-dir> --out <output-dir> --format all
```

GUI 参数：

```text
--target, -t    默认目标 Java 项目目录。
--host          HTTP host。默认：127.0.0.1。
--port          HTTP port。默认：8765。
--no-browser    不自动打开浏览器。
```

扫描参数：

```text
--target, -t    目标 Java 项目目录。
--out, -o       输出目录。默认：reports。
--format, -f    all、json、markdown、md、html 或 sarif。可以传入多次。
--import-sarif  导入外部 SARIF 2.1.0 文件。可以传入多次。
--fail-on       none、high、medium 或 low。当发现达到阈值的 finding 时返回非 0。
```

示例：

```powershell
python -m javasecatlas gui -t examples/spring-vuln-demo
python -m javasecatlas scan -t examples/spring-vuln-demo -o reports -f html -f sarif
python -m javasecatlas scan -t C:\path\to\spring-app -o audit-output --fail-on high
```

## Import Semgrep / CodeQL SARIF

JavaSecAtlas V1.2 可以把 Semgrep、CodeQL 等外部工具生成的 SARIF 2.1.0 结果导入为 `external.<tool>.<ruleId>` findings，并保留 `external-sarif`、`tool:semgrep` 或 `tool:codeql` 等标签。导入结果会和原生 Java/Spring 审计线索一起输出到 JSON、Markdown、HTML 和 SARIF 报告，便于后续人工研判、Agent 复核和交付整理。

这是一层审计工作流编排与报告聚合能力，不是新的 SAST 引擎，也不替代 Semgrep、CodeQL、Fortify 或其他专业扫描器。

Semgrep 示例：

```powershell
semgrep scan --config auto --sarif --output semgrep.sarif C:\path\to\spring-app
python -m javasecatlas scan -t C:\path\to\spring-app -o audit-output -f all --import-sarif semgrep.sarif
```

CodeQL 示例：

```powershell
codeql database create codeql-db --language=java --source-root C:\path\to\spring-app
codeql database analyze codeql-db codeql/java-queries --format=sarif-latest --output codeql.sarif
python -m javasecatlas scan -t C:\path\to\spring-app -o audit-output -f html -f sarif --import-sarif codeql.sarif
```

多个 SARIF 文件可以重复传入：

```powershell
python -m javasecatlas scan -t C:\path\to\spring-app -o audit-output -f all --import-sarif semgrep.sarif --import-sarif codeql.sarif
```

## Agent Review

Agent 模块将发现项发送至任意 OpenAI 兼容的 chat completions API 进行深度安全复核。如未配置 Agent，GUI 生成离线复核记录。

### GUI 配置（推荐）

打开侧边栏的 **Agent 配置** 面板：

1. 填入 **API 地址**（例如 `https://api.openai.com/v1`）和 **API Key**
2. 点击 **获取模型列表** 从 API 拉取可用模型
3. 从下拉框中选择模型
4. 点击 **保存**

### 复核功能

- **实时流式输出** — AI 回复逐字显示，带旋转进度动画。
- **文件按需读取** — Agent 在回复中写入 `[FILE:相对路径.java]` 即可请求读取项目中任意源码文件，后端读取后反馈继续分析（最多 5 轮）。
- **批量复核** — 点击 **复核全部** 将所有发现项逐一发送给 AI，生成合并报告。
- **Markdown 渲染** — AI 回复中的标题、代码块、粗体、列表等自动渲染为格式化 HTML。
- **中文优化提示词** — 系统提示词引导 Agent 使用中文输出结构化复核报告，涵盖可达性分析、利用条件、误报排除、修复方案、回归测试。

### 环境变量配置

也可以通过环境变量配置：

| 变量 | 说明 | 示例 |
|---|---|---|
| `JAVASECATLAS_API_URL` | API 基础地址 | `https://api.openai.com/v1` |
| `JAVASECATLAS_API_KEY` | API 密钥 | `sk-...` |
| `JAVASECATLAS_MODEL` | 模型名称 | `gpt-4o` |
| `JAVASECATLAS_AGENT_TIMEOUT` | 超时秒数 | `120` |

或使用旧的命令行模式：

| 变量 | 说明 |
|---|---|
| `JAVASECATLAS_AGENT_CMD` | 从 stdin 接收 JSON 的 shell 命令 |

## 规则模型

JavaSecAtlas v1.2.0 的内置规则刻意保持简单、可审计：

1. 查找敏感 Java/Spring API。
2. 检查附近代码是否存在请求可控输入。
3. 检查附近代码是否存在常见加固模式。
4. 生成带有置信度和修复建议的 finding。

这种方式适合审计准备、报告生成和规则原型开发，但不会假装可以替代 CodeQL、Semgrep 或完整的跨过程数据流引擎。

## 能力边界

- 当前规则是启发式扫描和审计辅助，不是完整跨过程污点分析。
- finding 表示可疑审计线索，不表示漏洞已经可利用。
- Agent 复核用于辅助阅读、追问和修复建议生成，不替代人工验证。
- 大型开源项目审计、私有安全报告或公开漏洞结论，需要基于独立复现、影响评估和负责任披露流程。
- 本项目仅用于授权代码审计、内部 AppSec 流程、开源安全研究和防御性规则开发。

## 项目结构

```text
JavaSecAtlas/
  launch.bat                  # Windows 一键启动器
  launch.ps1                  # PowerShell 启动器
  src/javasecatlas/
    agent.py                  # AI Agent：API 复核、文件读取、流式输出
    cli.py                    # CLI 参数解析
    gui.py                    # 浏览器 GUI + HTTP 服务器
    scanner.py                # 核心扫描器：文件/路由/注解提取
    sarif_importer.py         # 外部 Semgrep / CodeQL SARIF 结果导入
    models.py                 # 数据类：Finding、Route、ScanResult 等
    reporters.py              # JSON/Markdown/HTML/SARIF 报告生成
    triage.py                 # 确定性 triage notes
    rules/                    # 内置安全规则（SSRF、XXE、SpEL 等）
  examples/
    spring-vuln-demo/         # 存在漏洞的 Spring Boot demo 项目
  tests/
  .github/workflows/
```

## 开发

运行测试：

```powershell
python -m pip install -e .
python -m unittest discover -s tests
```

运行冒烟扫描：

```powershell
.\launch.ps1 scan
```

## 路线图

- 更多外部 SARIF 生产工具适配。
- 可配置规则包。
- 改进 Java 方法和注解解析。
- Finding 状态工作流（已确认 / 误报 / 待复核）。
- Dubbo 和 Shiro 攻击面提取器。
- 更多 vulnerable/fixed 回归示例。

## 合规使用

JavaSecAtlas 仅用于授权代码审计、内部 AppSec 工作流、开源安全研究和防御性规则开发。不要在授权范围外使用它扫描或披露问题。
