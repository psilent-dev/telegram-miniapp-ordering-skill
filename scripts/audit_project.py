#!/usr/bin/env python3
"""Read-only preflight for a Telegram Mini App ordering project.

Heuristics only: findings are prompts for review, not proof of correctness.
No files are written and no network calls are made.

Usage:
    python audit_project.py --project .
    python audit_project.py --project . --strict
    python audit_project.py --project . --json
    python audit_project.py --project . --no-reference-scan
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    "dist",
    "build",
    "coverage",
    "htmlcov",
    ".idea",
    ".vscode",
}
TEXT_SUFFIXES = {
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".html",
    ".htm",
    ".css",
    ".scss",
    ".json",
    ".md",
    ".txt",
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".cfg",
    ".sql",
    ".sh",
    ".ps1",
    ".example",
    ".sample",
    ".template",
}
TEXT_NAMES = {
    ".gitignore",
    ".dockerignore",
    "dockerfile",
    "procfile",
    "makefile",
}
ENV_EXAMPLES = (".env.example", ".env.sample", ".env.template")
DEFAULT_LOG_CHAT_ID = -5369829261
LOG_CHAT_ID_RE = re.compile(r"^\s*LOG_CHAT_ID\s*=\s*(-?\d+)\b", re.MULTILINE)
LEGACY_LOG_RE = re.compile(r"DEVELOPER_CHAT_ID|developer_chat_id")
CODE_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
MAX_TEXT_BYTES = 1_000_000
MAX_LINE_CHARS = 240

# Deliberately markers of the reference project. If another project legitimately
# uses one of these words for its own business, review the warning and keep it.
REFERENCE_MARKERS = (
    "серго",
    "шаурм",
    "батайск",
    "куйбышев",
    "951 522-96-88",
    "sergo",
    "shawarma_chicken",
    "shawarma_pork",
)
TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_-])\d{6,12}:[A-Za-z0-9_-]{30,64}(?![A-Za-z0-9_-])")
TEST_PATH_RE = re.compile(
    r"(^|/)(test_[^/]+\.py|[^/]+_test\.py|[^/]+\.(test|spec)\.(js|jsx|ts|tsx))$"
)

TEST_PROBES: tuple[tuple[str, str], ...] = (
    ("проверка Telegram initData", r"webappdata|init[_ ]?data|initData"),
    ("серверный расчёт цены", r"validate_and_price|total_price|line_total|total_minor|unit_price"),
    ("защита переходов статусов", r"allowed_from|allowed_status|allowedTransition|\btransition\b"),
    ("идемпотентность заказа", r"idempoten|idempotency|client_request_id|request_key|Idempotency-Key"),
    (
        "устойчивость уведомлений (outbox/retry/delivery status)",
        r"outbox|notification.*(?:fail|retry|pending)|delivery.*(?:fail|pending|sent|error)|notify.*(?:retry|fail)",
    ),
    ("экранирование HTML", r"html\.escape|escapeHtml|escape_html|markupsafe|&lt;"),
    (
        "проверка времени/слотов на сервере",
        r"zoneinfo|ZoneInfo|out.?of.?hours|invalid.*(?:time|slot)|slot.*(?:invalid|reject|404|409)|pickup.*(?:outside|invalid|reject)",
    ),
    (
        "защита статики от обхода пути",
        r"\.\./|\.\.\\\\|path traversal|traversal|resolve\(\).*is_relative_to|static.*(?:traversal|escape|outside)",
    ),
    (
        "логирование /start в общий чат (LOG_CHAT_ID)",
        r"log_chat_id|LOG_CHAT_ID|notify_log_start|send_log_message",
    ),
)

# Design heuristics adapted from taste-skill. Warnings only: a brand may still
# justify a colour or a glass panel, but the decision must be conscious.
GENERIC_AI_STYLE_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"#(?:7c3aed|8b5cf6|a855f7|9333ea|6d28d9|c084fc|a78bfa|6366f1|4f46e5)\b", "заготовленный фиолетовый/индиго"),
    (r"backdrop-filter\s*:\s*[^;]*blur", "стеклянная подложка (backdrop-filter: blur)"),
)
DESIGN_BRIEF_PROBES: tuple[tuple[str, str], ...] = (
    ("визуальный тезис", r"(?:визуальный тезис|visual thesis)[^\n]{0,90}:\s*\S"),
    ("три сверстника", r"(?:сверстник|сверстников|peers?|same[- ]trade references?)[^\n]{0,140}:\s*\S"),
    ("палитра", r"(?:палитр|palette)[^\n]{0,140}:\s*\S"),
    ("шрифты", r"(?:шрифт|типографик|typeface|typography|font)[^\n]{0,140}:\s*\S"),
    ("первый экран", r"(?:первый экран|first screen|hero)[^\n]{0,140}:\s*\S"),
    ("движение", r"(?:движени|motion|animation)[^\n]{0,140}:\s*\S"),
    ("фото", r"(?:фото|фотограф|photograph|imagery)[^\n]{0,140}:\s*\S"),
    ("анти-slop", r"(?:анти-slop|anti-slop|что сознательно не делаем|what we avoid)[^\n]{0,140}:\s*\S"),
)


def _clean(text: str) -> str:
    return " ".join(text.split())[:MAX_LINE_CHARS]


def _is_relevant_file(name: str, suffix: str) -> bool:
    if suffix.lower() in TEXT_SUFFIXES:
        # Skip obvious lockfiles and minified bundles: they are huge and noisy.
        if name.endswith((".lock", ".lockb")) or ".min." in name:
            return False
        return True
    lower = name.lower()
    if lower in TEXT_NAMES or lower.startswith("readme"):
        return True
    return False


def collect_text_files(root: Path) -> tuple[list[tuple[str, str]], list[str], int]:
    """Return ([(relative_path, text)], all_relative_file_paths, skipped_large)."""
    texts: list[tuple[str, str]] = []
    all_files: list[str] = []
    skipped_large = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if path.is_symlink():
                continue
            rel = path.relative_to(root).as_posix()
            all_files.append(rel)
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if not _is_relevant_file(filename, path.suffix):
                continue
            if size > MAX_TEXT_BYTES:
                skipped_large += 1
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            texts.append((rel, text))
    return texts, all_files, skipped_large


def _add(findings: list[dict[str, Any]], severity: str, code: str, message: str, **extra: Any) -> None:
    item: dict[str, Any] = {"severity": severity, "code": code, "message": message}
    item.update({k: v for k, v in extra.items() if v is not None})
    findings.append(item)


def audit(root: Path, scan_reference: bool = True) -> dict[str, Any]:
    texts, all_files, skipped_large = collect_text_files(root)
    findings: list[dict[str, Any]] = []
    names_lower = {Path(p).name.lower() for p in all_files}

    # --- Required artifacts -------------------------------------------------
    if not any(n.startswith("readme") for n in names_lower):
        _add(findings, "error", "MISSING_README", "Нет README: опишите запуск, тесты, Telegram-настройку и режимы demo/prod.")

    env_example = next((e for e in ENV_EXAMPLES if e in names_lower), None)
    if env_example is None:
        _add(findings, "error", "MISSING_ENV_EXAMPLE", "Нет .env.example/.env.sample/.env.template с документацией переменных окружения.")

    # --- Shared bot logging standard ---------------------------------------
    log_chat_configured = False
    log_chat_status: dict[str, Any] = {}
    for example in ENV_EXAMPLES:
        p = root / example
        if not p.is_file():
            continue
        try:
            env_text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = LOG_CHAT_ID_RE.search(env_text)
        if not match:
            continue
        log_chat_configured = True
        log_chat_status = {
            "path": example,
            "line": env_text.count("\n", 0, match.start()) + 1,
            "value": int(match.group(1)),
        }
        break
    if not log_chat_configured:
        _add(
            findings,
            "error",
            "MISSING_LOG_CHAT_ID",
            "В .env.example нет LOG_CHAT_ID. Каждый новый бот обязан отправлять /start в общий чат "
            f"«Логи ботов» (ID {DEFAULT_LOG_CHAT_ID}). Добавьте LOG_CHAT_ID={DEFAULT_LOG_CHAT_ID}.",
        )
    elif log_chat_status.get("value") != DEFAULT_LOG_CHAT_ID:
        _add(
            findings,
            "warning",
            "LOG_CHAT_ID_CUSTOM",
            f"LOG_CHAT_ID={log_chat_status.get('value')} отличается от стандартного {DEFAULT_LOG_CHAT_ID}. "
            "Убедитесь, что это осознанное изменение общего чата логов.",
            path=log_chat_status.get("path"),
            line=log_chat_status.get("line"),
        )

    code_has_log_chat_id = any(
        re.search(r"\blog_chat_id\b|\bLOG_CHAT_ID\b", text)
        for rel, text in texts
        if Path(rel).suffix.lower() in CODE_SUFFIXES
    )
    if log_chat_configured and not code_has_log_chat_id:
        _add(
            findings,
            "warning",
            "LOG_CHAT_NOT_WIRED",
            "LOG_CHAT_ID указан в .env.example, но в коде не найден log_chat_id. "
            "Добавьте поле в Settings и отправку логов через модуль log_chat.py.",
        )

    legacy_log_files = [rel for rel, text in texts if LEGACY_LOG_RE.search(text)]
    if legacy_log_files:
        _add(
            findings,
            "warning",
            "LEGACY_DEVELOPER_LOGGING",
            "Найдена старая персональная схема логирования (DEVELOPER_CHAT_ID/developer_chat_id): "
            f"{', '.join(legacy_log_files[:3])}. Удалите её и используйте общий чат LOG_CHAT_ID.",
        )

    gitignore_text = ""
    if ".gitignore" in names_lower:
        gi_path = root / ".gitignore"
        try:
            gitignore_text = gi_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
    if ".gitignore" not in names_lower:
        _add(findings, "error", "MISSING_GITIGNORE", "Нет .gitignore: .env, БД и кеши должны игнорироваться.")
    else:
        lines = {ln.split("#", 1)[0].strip() for ln in gitignore_text.splitlines()}
        if not lines & {".env", "/.env", ".env*", "/.env*"}:
            _add(findings, "error", "ENV_NOT_IGNORED", "В .gitignore не найдено правило для .env (например, строка `.env`).")

    test_files = [p for p in all_files if TEST_PATH_RE.search(p)]
    if not test_files:
        _add(findings, "error", "MISSING_TESTS", "Не найдено тестовых файлов (test_*.py, *_test.py, *.test.js и т. п.).")

    rel_set = set(all_files)
    for required in ("PROJECT.md",):
        if required not in rel_set:
            _add(findings, "warning", "MISSING_BRIEF", "Нет PROJECT.md с брифом и отличиями от референса (см. assets/project-brief.md).")

    # --- Design direction and taste-skill heuristics ------------------------
    project_md = next((text for rel, text in texts if rel == "PROJECT.md"), None)
    if project_md is not None:
        filled = sum(
            1 for _, pattern in DESIGN_BRIEF_PROBES if re.search(pattern, project_md, re.IGNORECASE)
        )
        if filled < 5:
            missing = ", ".join(label for label, pattern in DESIGN_BRIEF_PROBES if not re.search(pattern, project_md, re.IGNORECASE))
            _add(
                findings,
                "warning",
                "DESIGN_BRIEF_INCOMPLETE",
                "В PROJECT.md не хватает заполненного визуального направления по taste-skill. "
                f"Не найдены/не заполнены: {missing}. Заполните раздел 6: визуальный тезис, три сверстника, "
                "палитра, шрифты, первый экран, фото, движение, анти-slop (см. references/design-taste.md).",
            )

    css_texts = [(rel, text) for rel, text in texts if Path(rel).suffix.lower() in {".css", ".scss"}]
    if css_texts:
        has_motion = any(
            re.search(r"@keyframes|\banimation\s*:|\btransition\s*:", text, re.IGNORECASE)
            for _, text in css_texts
        )
        has_reduced = any("prefers-reduced-motion" in text for _, text in css_texts)
        if has_motion and not has_reduced:
            _add(
                findings,
                "warning",
                "MISSING_REDUCED_MOTION",
                "В CSS есть анимации/переходы, но не найден prefers-reduced-motion. "
                "taste-skill требует показывать конечный результат сразу при reduced motion.",
            )

    missing_alt: dict[str, list[int]] = {}
    for rel, text in texts:
        if Path(rel).suffix.lower() not in {".html", ".htm"}:
            continue
        for match in re.finditer(r"<img\b[^>]*>", text, re.IGNORECASE | re.DOTALL):
            if not re.search(r"\balt\s*=", match.group(0), re.IGNORECASE):
                missing_alt.setdefault(rel, []).append(text.count("\n", 0, match.start()) + 1)
    for rel, lines in list(missing_alt.items())[:10]:
        shown = ", ".join(str(n) for n in lines[:8])
        _add(
            findings,
            "warning",
            "IMG_WITHOUT_ALT",
            f"Найдено {len(lines)} <img> без alt (строки {shown}{'…' if len(lines) > 8 else ''}). "
            "Добавьте alt для фото товаров/бизнеса или пустой alt для декоративных изображений.",
            path=rel,
        )

    generic_ai_hits = 0
    for rel, text in texts:
        if Path(rel).suffix.lower() not in {".css", ".scss", ".html", ".htm"}:
            continue
        markers = [label for pattern, label in GENERIC_AI_STYLE_PATTERNS if re.search(pattern, text, re.IGNORECASE)]
        if markers and generic_ai_hits < 10:
            generic_ai_hits += 1
            _add(
                findings,
                "warning",
                "GENERIC_AI_STYLE",
                f"Признаки типового AI-стиля: {', '.join(markers)}. "
                "taste-skill рекомендует избегать заготовленного фиолетового/неона и стеклянных карточек; "
                "если цвет или приём обоснованы брендом — оставьте и опишите это в PROJECT.md.",
                path=rel,
            )

    # --- Secret pattern outside .env ----------------------------------------
    for rel, text in texts:
        for lineno, line in enumerate(text.splitlines(), 1):
            for match in TOKEN_RE.finditer(line):
                preview = match.group(0)[:6] + "…" + match.group(0)[-4:]
                _add(
                    findings,
                    "error",
                    "SECRET_LIKE_TOKEN",
                    f"Строка похожа на Telegram bot token ({preview}). Секреты должны быть только в .env, не в репозитории.",
                    path=rel,
                    line=lineno,
                )

    # --- Demo flag in env examples -----------------------------------------
    for example in ENV_EXAMPLES:
        p = root / example
        if not p.is_file():
            continue
        try:
            for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if re.match(r"^\s*ALLOW_DEMO_BROWSER\s*=\s*(true|1|yes|on)\b", line, re.IGNORECASE):
                    _add(
                        findings,
                        "warning",
                        "DEMO_BROWSER_IN_EXAMPLE",
                        f"{example}: ALLOW_DEMO_BROWSER=true. Для локального demo это нормально; убедитесь, что README и production-конфиг требуют false и запуск не проходит с включённым demo.",
                        path=example,
                        line=lineno,
                    )
        except OSError:
            pass

    # --- Reference project markers -----------------------------------------
    if scan_reference:
        hits: dict[str, list[tuple[str, int, str]]] = {m: [] for m in REFERENCE_MARKERS}
        for rel, text in texts:
            lowered = text.lower()
            for marker in REFERENCE_MARKERS:
                if marker in lowered and len(hits[marker]) < 20:
                    for lineno, line in enumerate(text.splitlines(), 1):
                        if marker in line.lower():
                            hits[marker].append((rel, lineno, _clean(line)))
                            if len(hits[marker]) >= 20:
                                break
        for marker, locs in hits.items():
            if not locs:
                continue
            first = "; ".join(f"{rel}:{lineno}" for rel, lineno, _ in locs[:3])
            _add(
                findings,
                "warning",
                "REFERENCE_MARKER",
                f"Найден маркер референсного проекта «{marker}» ({len(locs)}{'+' if len(locs) >= 20 else ''} вхождений; {first}). Если это не намеренный тот же бизнес — замените бренд/данные/идентификаторы на свои.",
            )

    # --- Hard-coded timezone heuristics ------------------------------------
    for rel, text in texts:
        if Path(rel).suffix.lower() not in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx"}:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if re.search(r"timedelta\s*\(\s*hours\s*=\s*3\s*\)|timezone_offset_hours", line):
                _add(
                    findings,
                    "warning",
                    "HARDCODED_TIMEZONE",
                    "Похоже на жёстко заданный часовой пояс/смещение. Для нового проекта берите IANA-пояс из конфигурации и храните время в UTC.",
                    path=rel,
                    line=lineno,
                )

    # --- Test coverage probes ----------------------------------------------
    test_texts = [(rel, text) for rel, text in texts if TEST_PATH_RE.search(rel)]
    for label, pattern in TEST_PROBES:
        if not any(re.search(pattern, text, re.IGNORECASE) for _, text in test_texts):
            _add(
                findings,
                "warning",
                "MISSING_TEST_PROBE",
                f"В тестах не найдено признаков покрытия: {label}. Это эвристика — проверьте вручную.",
            )

    # --- Summary ------------------------------------------------------------
    errors = sum(1 for f in findings if f["severity"] == "error")
    warnings = sum(1 for f in findings if f["severity"] == "warning")
    return {
        "project": str(root),
        "files_scanned": len(texts),
        "test_files": len(test_files),
        "skipped_large": skipped_large,
        "errors": errors,
        "warnings": warnings,
        "findings": findings,
    }


def print_human(result: dict[str, Any]) -> None:
    print("AUDIT telegram-miniapp-ordering")
    print(f"Project: {result['project']}")
    print(
        "Files scanned: {files_scanned} | Test files: {test_files} | Skipped large: {skipped_large}".format(
            **result
        )
    )
    print()
    errors = [f for f in result["findings"] if f["severity"] == "error"]
    warnings = [f for f in result["findings"] if f["severity"] == "warning"]
    if errors:
        print(f"ERRORS ({len(errors)})")
        for f in errors:
            loc = f" [{f['path']}:{f['line']}]" if f.get("path") and f.get("line") else (f" [{f['path']}]" if f.get("path") else "")
            print(f"  - {f['code']}{loc}: {f['message']}")
        print()
    if warnings:
        print(f"WARNINGS ({len(warnings)})")
        for f in warnings:
            loc = f" [{f['path']}:{f['line']}]" if f.get("path") and f.get("line") else (f" [{f['path']}]" if f.get("path") else "")
            print(f"  - {f['code']}{loc}: {f['message']}")
        print()
    if not errors and not warnings:
        print("OK: базовых замечаний не найдено. Скрипт не заменяет тесты и ручную проверку.")
    print(f"SUMMARY: errors={result['errors']} warnings={result['warnings']}")


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Read-only heuristic audit for Telegram Mini App ordering projects.")
    parser.add_argument("--project", default=".", help="Project root directory (default: current directory).")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON instead of text.")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero on warnings as well as errors.")
    parser.add_argument("--no-reference-scan", action="store_true", help="Do not scan for reference project brand markers.")
    args = parser.parse_args(argv)

    root = Path(args.project).expanduser().resolve()
    if not root.is_dir():
        print(f"ERROR: project directory not found: {root}", file=sys.stderr)
        return 2

    result = audit(root, scan_reference=not args.no_reference_scan)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print_human(result)

    if result["errors"] > 0:
        return 1
    if args.strict and result["warnings"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
