# Demo 扫描结果

更新时间：2026-06-09

本文件记录 `v0.1.0-alpha` 在内置 demo 项目上的可复现结果，用于 README、作品集、简历附件和面试讲解。

## 运行命令

```powershell
$env:PYTHONPATH="src"
python -m javasecatlas scan --target examples/spring-vuln-demo --out reports --format all
python -m unittest discover -s tests
```

也可以使用 Windows 一键脚本：

```powershell
.\launch.ps1 scan
```

## 扫描摘要

| 指标 | 结果 |
|---|---:|
| 目标项目 | `examples/spring-vuln-demo` |
| Java 文件 | 2 |
| Spring 路由 | 5 |
| Findings | 14 |
| 高危 findings | 10 |
| 中危 findings | 4 |
| 单元测试 | 4 个测试通过 |

## 规则命中分布

| Rule ID | 数量 |
|---|---:|
| `java.spel.expression-injection` | 5 |
| `java.path-traversal.filesystem-sink` | 4 |
| `java.ssrf.network-sink` | 2 |
| `java.file-upload.unsafe-write` | 2 |
| `java.xxe.insecure-parser` | 1 |

## 输出文件

```text
reports/
  javasecatlas-report.json
  javasecatlas-report.md
  javasecatlas-report.html
  javasecatlas-report.sarif
```

## 解释口径

- demo 项目故意放入典型 Java/Web 风险点，用于验证规则命中、报告输出和 GUI/Agent 工作流。
- 14 条 findings 是审计线索，不等同于真实生产漏洞数量。
- 当前版本重点验证攻击面提取、启发式规则、报告格式和 AI 辅助复核流程。
- 真实项目审计需要进一步结合路由可达性、鉴权状态、输入可控性、部署配置和人工复现。

