from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .models import ProjectInfo, Route, ScanResult, SecurityAnnotation
from .rules import default_rules


@dataclass
class JavaFile:
    path: Path
    relative_path: str
    content: str
    lines: list[str]


@dataclass
class ScanContext:
    root: Path
    java_files: list[JavaFile]


ROUTE_METHODS = {
    "GetMapping": ["GET"],
    "PostMapping": ["POST"],
    "PutMapping": ["PUT"],
    "DeleteMapping": ["DELETE"],
    "PatchMapping": ["PATCH"],
}

ROUTE_ANNOTATIONS = set(ROUTE_METHODS) | {"RequestMapping"}
SECURITY_ANNOTATIONS = {
    "RequiresPermissions",
    "RequiresRoles",
    "PreAuthorize",
    "PostAuthorize",
    "Secured",
    "RolesAllowed",
    "PermitAll",
    "DenyAll",
}


def scan_project(root: Path) -> ScanResult:
    root = root.resolve()
    java_files = _load_java_files(root)
    context = ScanContext(root=root, java_files=java_files)
    project = _inspect_project(root, java_files)
    routes, security_annotations = _extract_attack_surface(context)

    findings = []
    for rule in default_rules():
        findings.extend(rule.scan(context))

    findings.sort(key=lambda item: (item.file, item.line, item.rule_id))
    return ScanResult(
        project=project,
        routes=routes,
        security_annotations=security_annotations,
        findings=findings,
    )


def _inspect_project(root: Path, java_files: list[JavaFile]) -> ProjectInfo:
    build_systems = []
    if (root / "pom.xml").exists():
        build_systems.append("maven")
    if (root / "build.gradle").exists() or (root / "build.gradle.kts").exists():
        build_systems.append("gradle")
    if (root / "settings.gradle").exists() or (root / "settings.gradle.kts").exists():
        build_systems.append("gradle-settings")
    return ProjectInfo(
        root=str(root),
        build_systems=build_systems or ["unknown"],
        java_files=len(java_files),
        scanned_files=[item.relative_path for item in java_files],
    )


def _load_java_files(root: Path) -> list[JavaFile]:
    ignored_parts = {".git", "target", "build", ".gradle", ".idea", ".mvn"}
    files = []
    for path in sorted(root.rglob("*.java")):
        if ignored_parts.intersection(path.parts):
            continue
        content = path.read_text(encoding="utf-8", errors="ignore")
        files.append(
            JavaFile(
                path=path,
                relative_path=path.relative_to(root).as_posix(),
                content=content,
                lines=content.splitlines(),
            )
        )
    return files


def _extract_attack_surface(context: ScanContext) -> tuple[list[Route], list[SecurityAnnotation]]:
    routes: list[Route] = []
    security_annotations: list[SecurityAnnotation] = []

    for java_file in context.java_files:
        pending: list[tuple[str, int]] = []
        current_controller = _guess_class_name(java_file.content) or "(unknown)"
        class_base_paths: list[str] = [""]
        class_security: list[str] = []

        for idx, line in enumerate(java_file.lines, start=1):
            stripped = line.strip()
            if stripped.startswith("@"):
                pending.append((stripped, idx))
                continue

            if " class " in f" {stripped} " or stripped.startswith("class "):
                current_controller = _extract_class_name(stripped) or current_controller
                class_base_paths = _paths_from_annotations(pending) or [""]
                class_security = _security_from_annotations(pending)
                for annotation in class_security:
                    security_annotations.append(
                        SecurityAnnotation(
                            file=java_file.relative_path,
                            line=idx,
                            symbol=current_controller,
                            annotation=annotation,
                        )
                    )
                pending = []
                continue

            method_name = _extract_method_name(stripped)
            if method_name and pending:
                method_routes = _route_annotations(pending)
                method_security = _security_from_annotations(pending)
                for annotation in method_security:
                    security_annotations.append(
                        SecurityAnnotation(
                            file=java_file.relative_path,
                            line=idx,
                            symbol=f"{current_controller}.{method_name}",
                            annotation=annotation,
                        )
                    )

                if method_routes:
                    for route_annotation, route_line in method_routes:
                        method_paths = _paths_from_annotation(route_annotation) or [""]
                        http_methods = _http_methods_from_annotation(route_annotation)
                        for base in class_base_paths:
                            for method_path in method_paths:
                                routes.append(
                                    Route(
                                        file=java_file.relative_path,
                                        line=route_line,
                                        controller=current_controller,
                                        handler=method_name,
                                        http_methods=http_methods,
                                        path=_join_paths(base, method_path),
                                        security_annotations=class_security + method_security,
                                    )
                                )
                pending = []
                continue

            if stripped and not stripped.startswith("//"):
                pending = []

    routes.sort(key=lambda item: (item.file, item.line, item.path))
    security_annotations.sort(key=lambda item: (item.file, item.line, item.symbol))
    return routes, security_annotations


def _route_annotations(pending: list[tuple[str, int]]) -> list[tuple[str, int]]:
    results = []
    for annotation, line in pending:
        name = _annotation_name(annotation)
        if name in ROUTE_ANNOTATIONS:
            results.append((annotation, line))
    return results


def _paths_from_annotations(pending: list[tuple[str, int]]) -> list[str]:
    paths: list[str] = []
    for annotation, _line in pending:
        if _annotation_name(annotation) in ROUTE_ANNOTATIONS:
            paths.extend(_paths_from_annotation(annotation))
    return paths


def _paths_from_annotation(annotation: str) -> list[str]:
    values = re.findall(r'"([^"]*)"', annotation)
    if values:
        return values
    return [""]


def _http_methods_from_annotation(annotation: str) -> list[str]:
    name = _annotation_name(annotation)
    if name in ROUTE_METHODS:
        return ROUTE_METHODS[name]
    methods = re.findall(r"RequestMethod\.([A-Z]+)", annotation)
    return methods or ["ANY"]


def _security_from_annotations(pending: list[tuple[str, int]]) -> list[str]:
    annotations = []
    for annotation, _line in pending:
        if _annotation_name(annotation) in SECURITY_ANNOTATIONS:
            annotations.append(annotation)
    return annotations


def _annotation_name(annotation: str) -> str:
    match = re.match(r"@(?:[\w.]+\.)?(\w+)", annotation)
    return match.group(1) if match else ""


def _extract_class_name(line: str) -> str | None:
    match = re.search(r"\bclass\s+(\w+)", line)
    return match.group(1) if match else None


def _guess_class_name(content: str) -> str | None:
    match = re.search(r"\bclass\s+(\w+)", content)
    return match.group(1) if match else None


def _extract_method_name(line: str) -> str | None:
    if "(" not in line or ")" not in line or line.startswith("if "):
        return None
    match = re.search(
        r"\b(?:public|protected|private)\s+(?:static\s+)?(?:[\w<>\[\], ?]+\s+)+(\w+)\s*\(",
        line,
    )
    return match.group(1) if match else None


def _join_paths(base: str, child: str) -> str:
    base = (base or "").strip()
    child = (child or "").strip()
    if not base and not child:
        return "/"
    joined = "/".join(part.strip("/") for part in [base, child] if part.strip("/"))
    return f"/{joined}" if joined else "/"

