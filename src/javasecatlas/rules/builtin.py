from __future__ import annotations

from .base import Rule, contains_any, iter_line_matches, window


class SsrfRule(Rule):
    rule_id = "java.ssrf.network-sink"
    title = "Potential SSRF network sink"
    severity = "high"
    confidence = "medium"
    cwe = "CWE-918"
    tags = ["ssrf", "network", "spring"]
    references = ["https://cwe.mitre.org/data/definitions/918.html"]

    patterns = [
        r"\bnew\s+URL\s*\(",
        r"\.openConnection\s*\(",
        r"\bRestTemplate\s*\(",
        r"\brestTemplate\.(?:getForObject|getForEntity|postForObject|exchange|execute)\s*\(",
        r"\bWebClient\.(?:create|builder)\s*\(",
        r"\bHttpClientBuilder\b",
        r"\bOkHttpClient\b",
    ]

    def scan(self, context) -> list:
        findings = []
        for java_file in context.java_files:
            for line_number, column, line, _pattern in iter_line_matches(java_file, self.patterns):
                nearby = window(java_file, line_number)
                external_input = contains_any(
                    nearby,
                    [
                        "@RequestParam",
                        "@PathVariable",
                        "@RequestBody",
                        "getParameter(",
                        "HttpServletRequest",
                        "String url",
                        "String uri",
                        "String target",
                    ],
                )
                findings.append(
                    self.finding(
                        java_file,
                        line_number,
                        column,
                        "Network request sink is close to request-controlled input.",
                        line,
                        "Validate and canonicalize target URLs, enforce protocol/host allowlists, block private address ranges, and set timeouts.",
                        severity="high" if external_input else "medium",
                        confidence="high" if external_input else "low",
                    )
                )
        return findings


class XxeRule(Rule):
    rule_id = "java.xxe.insecure-parser"
    title = "XML parser may allow XXE"
    severity = "high"
    confidence = "medium"
    cwe = "CWE-611"
    tags = ["xxe", "xml"]
    references = ["https://cwe.mitre.org/data/definitions/611.html"]

    patterns = [
        r"\bDocumentBuilderFactory\.newInstance\s*\(",
        r"\bSAXParserFactory\.newInstance\s*\(",
        r"\bXMLInputFactory\.newInstance\s*\(",
        r"\bSAXReader\s*\(",
    ]

    secure_markers = [
        "FEATURE_SECURE_PROCESSING",
        "disallow-doctype-decl",
        "external-general-entities",
        "external-parameter-entities",
        "ACCESS_EXTERNAL_DTD",
        "ACCESS_EXTERNAL_SCHEMA",
        "SUPPORT_DTD",
        "isSupportingExternalEntities",
    ]

    def scan(self, context) -> list:
        findings = []
        for java_file in context.java_files:
            for line_number, column, line, _pattern in iter_line_matches(java_file, self.patterns):
                nearby = window(java_file, line_number, radius=12)
                if contains_any(nearby, self.secure_markers):
                    continue
                findings.append(
                    self.finding(
                        java_file,
                        line_number,
                        column,
                        "XML parser is created without nearby XXE hardening options.",
                        line,
                        "Disable DTDs and external entities, enable secure processing, and restrict external DTD/schema access before parsing untrusted XML.",
                    )
                )
        return findings


class SpelInjectionRule(Rule):
    rule_id = "java.spel.expression-injection"
    title = "Potential SpEL expression injection"
    severity = "high"
    confidence = "medium"
    cwe = "CWE-94"
    tags = ["spel", "expression-injection", "spring"]
    references = ["https://cwe.mitre.org/data/definitions/94.html"]

    patterns = [
        r"\bSpelExpressionParser\b",
        r"\bExpressionParser\b",
        r"\.parseExpression\s*\(",
        r"\bStandardEvaluationContext\b",
    ]

    def scan(self, context) -> list:
        findings = []
        for java_file in context.java_files:
            for line_number, column, line, _pattern in iter_line_matches(java_file, self.patterns):
                nearby = window(java_file, line_number)
                external_input = contains_any(
                    nearby,
                    ["@RequestParam", "@RequestBody", "getParameter(", "String expr", "String expression"],
                )
                findings.append(
                    self.finding(
                        java_file,
                        line_number,
                        column,
                        "Expression parsing is close to request-controlled input.",
                        line,
                        "Avoid evaluating user-controlled expressions. If expression support is required, use a restricted evaluation context and allowlist supported operations.",
                        severity="high" if external_input else "medium",
                        confidence="high" if external_input else "low",
                    )
                )
        return findings


class PathTraversalRule(Rule):
    rule_id = "java.path-traversal.filesystem-sink"
    title = "Potential path traversal filesystem sink"
    severity = "high"
    confidence = "medium"
    cwe = "CWE-22"
    tags = ["path-traversal", "filesystem"]
    references = ["https://cwe.mitre.org/data/definitions/22.html"]

    patterns = [
        r"\bnew\s+File\s*\(",
        r"\bPaths\.get\s*\(",
        r"\bPath\.of\s*\(",
        r"\bFileInputStream\s*\(",
        r"\bFileOutputStream\s*\(",
        r"\bFiles\.(?:readAllBytes|readString|copy|write|delete)\s*\(",
        r"\bResourceUtils\.getFile\s*\(",
    ]

    safe_markers = ["normalize(", ".normalize()", ".toRealPath(", ".startsWith(", "FilenameUtils.getName"]

    def scan(self, context) -> list:
        findings = []
        for java_file in context.java_files:
            for line_number, column, line, _pattern in iter_line_matches(java_file, self.patterns):
                nearby = window(java_file, line_number)
                if contains_any(nearby, self.safe_markers):
                    continue
                external_input = contains_any(
                    nearby,
                    [
                        "@RequestParam",
                        "@PathVariable",
                        "getParameter(",
                        "getOriginalFilename(",
                        "String file",
                        "String path",
                        "String filename",
                    ],
                )
                if not external_input:
                    continue
                findings.append(
                    self.finding(
                        java_file,
                        line_number,
                        column,
                        "Filesystem operation appears to use request-controlled path data without normalization boundary checks.",
                        line,
                        "Resolve paths against a fixed base directory, normalize/canonicalize them, and enforce that the final path stays inside the intended directory.",
                        confidence="high",
                    )
                )
        return findings


class FileUploadRule(Rule):
    rule_id = "java.file-upload.unsafe-write"
    title = "Potential unsafe file upload handling"
    severity = "medium"
    confidence = "medium"
    cwe = "CWE-434"
    tags = ["file-upload", "spring"]
    references = ["https://cwe.mitre.org/data/definitions/434.html"]

    patterns = [
        r"\bMultipartFile\b",
        r"\.transferTo\s*\(",
        r"\bFiles\.copy\s*\([^;]*getInputStream\s*\(",
    ]

    guard_markers = [
        "getSize(",
        "getContentType(",
        "allowed",
        "extension",
        "FilenameUtils.getName",
        "normalize(",
        ".startsWith(",
        "virus",
        "scan",
    ]

    def scan(self, context) -> list:
        findings = []
        for java_file in context.java_files:
            if "MultipartFile" not in java_file.content:
                continue
            for line_number, column, line, _pattern in iter_line_matches(java_file, self.patterns):
                nearby = window(java_file, line_number, radius=10)
                if ".transferTo(" not in nearby and "Files.copy" not in nearby:
                    continue
                if contains_any(nearby, self.guard_markers):
                    continue
                findings.append(
                    self.finding(
                        java_file,
                        line_number,
                        column,
                        "Multipart upload is written to disk without nearby extension, size, content-type, or path boundary checks.",
                        line,
                        "Validate extension and content type, enforce size limits, generate server-side filenames, normalize destination paths, and store outside the web root.",
                    )
                )
        return findings

