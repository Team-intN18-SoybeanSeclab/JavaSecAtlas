# JavaSecAtlas 项目简介卡片

## 项目定位

JavaSecAtlas 是一个面向 Java/Spring 代码审计的轻量级安全审计工作区。它把攻击面提取、启发式 SAST 规则扫描、报告生成、本地 GUI 和 AI Agent 复核串成一个可复用流程，适合用于授权代码审计、AppSec 规则原型、安全报告整理和面试项目展示。

## 解决的问题

- 人工审计前需要快速了解 Spring 路由、权限注解和可疑 sink。
- 轻量规则命中后需要统一的 JSON/Markdown/HTML/SARIF 报告。
- AI 辅助审计需要源码上下文、复核记录和可控的人工验证边界。
- 安全工具项目需要能本地运行、能解释、能测试、能展示。

## 已实现能力

- Maven / Gradle 项目元数据识别。
- Spring 路由提取。
- Shiro / Spring Security 权限注解提取。
- SSRF、XXE、SpEL、路径穿越、文件上传五类启发式规则。
- deterministic triage notes，输出 source/sink 线索、利用前提问题和修复建议。
- JSON、Markdown、HTML、SARIF 报告。
- 本地浏览器 GUI，支持目标选择、严重性统计、finding 详情、源码上下文和实时输出。
- OpenAI 兼容 Agent 复核，支持模型配置、单项/批量复核、源码按需读取、多轮分析和会话持久化。
- Windows 一键启动脚本。
- demo 靶场、unittest 和 GitHub Actions CI。

## 技术栈

- Python package + CLI。
- 本地 HTTP GUI。
- Java/Spring demo 项目。
- SARIF 报告格式。
- OpenAI compatible chat completions API。
- GitHub Actions。

## 可验证结果

- 内置 demo：2 个 Java 文件、5 个 Spring 路由、14 条 findings。
- 规则命中：SpEL、路径穿越、SSRF、文件上传、XXE。
- 测试：`python -m unittest discover -s tests`，4 个测试通过。
- 输出报告：JSON、Markdown、HTML、SARIF。

## 当前边界

- 不声称完整跨过程污点分析。
- 不自动确认漏洞可利用。
- Agent 复核是辅助研判，不替代人工验证。
- 当前规则更适合审计准备、规则原型和报告生成，真实漏洞结论需要独立复现。

## 简历表达建议

> 设计并开发 JavaSecAtlas Java 白盒审计辅助工具，面向 Java/Spring 项目的攻击面提取、启发式 SAST 规则扫描和 AI 辅助复核；支持 Spring 路由、Shiro/Spring Security 权限注解提取，内置 SSRF、XXE、SpEL、路径穿越、文件上传等规则，生成 JSON/Markdown/HTML/SARIF 报告，并提供本地浏览器 GUI 和 OpenAI 兼容 Agent 复核能力。

## 后续路线

- GitHub release assets 和截图。
- Shiro / Dubbo 只读验证材料。
- CodeQL / Semgrep SARIF 导入。
- 规则测试样例和 vulnerable/fixed 回归数据。
- finding 状态流转：待复核、已确认、误报、已修复。

