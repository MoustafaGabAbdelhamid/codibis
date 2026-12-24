"""``sca``: scan, explain and fix code from the terminal or in a build pipeline.

The engine runs directly in this process. No server is needed.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pydantic import ValidationError

from engine import (
    MAX_FILE_BYTES,
    RuleError,
    ScanResult,
    Severity,
    analyze,
    default_rules,
    detect_language,
    fix_all,
    mask_secrets,
    unified_diff,
)
from engine.collect import collect, is_link
from engine.core import LANGUAGE_NAMES
from engine.decode import decode, is_plain_utf8
from engine.models import Finding
from engine.version import TOOL_NAME, VERSION
from report import compare, only_new, render, render_comparison

from .terminal import Terminal, clean, clean_text

OK, FOUND, ERROR = 0, 1, 2
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
_LABELS = {"source": "comes in", "flows": "is passed on", "sink": "does damage"}


class CommandError(Exception):
    """Shown to the user as one line, without a stack trace."""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sca", description=f"{TOOL_NAME} finds, explains and fixes security problems in Python, C and JavaScript code."
    )
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {VERSION}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")

    scan = commands.add_parser("scan", help="scan a file or a folder")
    scan.add_argument("path", type=Path, help="file or folder to scan")
    scan.add_argument("--lang", choices=["auto", "python", "c", "javascript"], default="auto", help="language (default: by file name)")
    scan.add_argument("--format", choices=["text", "html", "json", "sarif"], default="text", help="kind of report")
    scan.add_argument("-o", "--output", type=Path, metavar="FILE", help="write the report to a file")
    scan.add_argument(
        "--fail-on",
        choices=[severity.value.lower() for severity in Severity],
        metavar="SEVERITY",
        help="exit with code 1 if a finding is at least this severe: critical, high, medium or low",
    )
    scan.add_argument(
        "--baseline",
        type=Path,
        metavar="FILE",
        help="JSON report of an earlier scan: show and count only the problems that are new since then",
    )
    scan.add_argument("--brief", action="store_true", help="one line per finding")
    scan.add_argument(
        "--no-ignore", action="store_true", help="with --fail-on: also count findings that are suppressed with sca-ignore"
    )
    scan.add_argument("--no-color", action="store_true", help="plain text")

    fix = commands.add_parser("fix", help="show or apply verified fixes")
    fix.add_argument("path", type=Path, help="file or folder to fix")
    fix.add_argument("--write", action="store_true", help="change the files (without this, only show the changes)")
    fix.add_argument(
        "--with-warnings",
        action="store_true",
        help="also use fixes that change what the program accepts, such as JSON instead of pickle",
    )

    comparison = commands.add_parser("compare", help="compare two JSON reports")
    comparison.add_argument("before", type=Path)
    comparison.add_argument("after", type=Path)
    comparison.add_argument("-o", "--output", type=Path, metavar="FILE", help="write an HTML report")

    commands.add_parser("rules", help="list all rules")

    serve = commands.add_parser("serve", help="start the web app and the API for the VS Code extension")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this computer only)")
    serve.add_argument("--open", action="store_true", help="open the web app in the browser")
    serve.add_argument(
        "--allow-network", action="store_true", help="needed for --host: everybody on the network can then use this server"
    )
    return parser


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------


def _scan(options: argparse.Namespace) -> int:
    path: Path = options.path
    if not path.exists():
        raise CommandError(f"{path} does not exist.")
    baseline = _load(options.baseline) if options.baseline else None
    files = list(collect(path, MAX_FILE_BYTES))
    result = analyze(files, options.lang, project=path.resolve().name)
    if baseline is not None:
        result = only_new(baseline, result)
    if options.format == "text":
        terminal = Terminal(colour=False if options.no_color or options.output else None)
        if options.output:
            with options.output.open("w", encoding="utf-8") as stream:
                _with_stdout(stream, lambda: _print_result(terminal, result, options.brief))
        else:
            _print_result(terminal, result, options.brief)
    else:
        _deliver(render(result, options.format), options.output)
    if options.output:
        print(f"Report written to {options.output}. Score {result.score}/100, grade {result.grade}.", file=sys.stderr)
    if options.fail_on:
        limit = Severity(options.fail_on.capitalize()).rank
        counted = result.findings if options.no_ignore else result.open_findings
        blocking = [finding for finding in counted if finding.severity.rank <= limit]
        if blocking:
            print(f"Failed: {_count(len(blocking), 'finding')} of severity {options.fail_on} or worse.", file=sys.stderr)
            return FOUND
    return OK


def _with_stdout(stream, action) -> None:
    original, sys.stdout = sys.stdout, stream
    try:
        action()
    finally:
        sys.stdout = original


def _deliver(text: str, output: Path | None) -> None:
    if output is None:
        shown = clean_text(text) if sys.stdout.isatty() else text
        sys.stdout.buffer.write(shown.encode("utf-8", "replace") + b"\n")
    else:
        output.write_text(text, encoding="utf-8")


def _fix(options: argparse.Namespace) -> int:
    path: Path = options.path
    if not path.exists():
        raise CommandError(f"{path} does not exist.")
    terminal = Terminal()
    fixed = held_back = 0
    refused = False
    for name, data in collect(path, MAX_FILE_BYTES):
        language = detect_language(name)
        if language is None or len(data) > MAX_FILE_BYTES:
            continue
        text, _ = decode(data, language)
        new, outcomes, result = fix_all(name, text, language, with_warnings=options.with_warnings)
        verified = [outcome for outcome in outcomes if outcome.status == "verified"]
        waiting = [item for item in result.open_findings if item.autofix.available and item.autofix.warning]
        held_back += len(waiting)
        if not verified and not waiting:
            continue
        fixed += len(verified)
        amount = f"  {_count(len(verified), 'verified fix', 'verified fixes')}" if verified else ""
        terminal.line(terminal.paint(clean(name), "bold") + amount)
        # Build logs are often public, so secrets are hidden in what is printed.
        change = unified_diff(name, mask_secrets(name, text, language), mask_secrets(name, new, language))
        for line in change.splitlines()[2:]:
            style = "good" if line.startswith("+") else "Critical" if line.startswith("-") else "dim"
            terminal.line("  " + terminal.paint(clean(line), style))
        for outcome in verified:
            for text_line in filter(None, (outcome.warning, outcome.note)):
                terminal.line(terminal.paint(f"  Note: {clean(text_line)}", "dim"))
        for item in waiting:
            terminal.line(f"  Line {item.line}, {item.name}: not applied, because it changes what the program accepts.")
            terminal.line(terminal.paint(f"    {clean(item.autofix.warning)}", "dim"))
        if options.write and verified:
            target = path if path.is_file() else path / name
            problem = _write_problem(target, path, data)
            if problem:
                fixed -= len(verified)
                refused = True
                terminal.line(terminal.paint(f"  Not changed: {problem}", "Critical"))
            else:
                target.write_bytes(new.encode("utf-8"))
        left = len(result.open_findings) - len(waiting)
        if left:
            terminal.line(terminal.paint(f"  {_count(left, 'finding')} left for you to fix by hand", "dim"))
        terminal.line()
    if held_back:
        terminal.line(f"{_count(held_back, 'fix', 'fixes')} left to your decision. Read the notes above and add --with-warnings to apply them too.")
    if not fixed:
        terminal.line("Nothing was changed." if held_back or refused else "No automatic fix is available.")
    elif options.write:
        terminal.line(f"{_count(fixed, 'fix', 'fixes')} applied. Each one was checked with a new scan.")
    else:
        terminal.line(f"{_count(fixed, 'fix', 'fixes')} ready. Run again with --write to change the files.")
    return OK


def _write_problem(target: Path, root: Path, data: bytes) -> str | None:
    """A reason not to write a file. A link could lead out of the project folder."""
    if is_link(target) or not target.resolve().is_relative_to(root.resolve()):
        return "the file is a link."
    if target.stat().st_nlink > 1:
        return "the file has a second name somewhere else (hard link)."
    if not is_plain_utf8(data):
        return "the file is not plain UTF-8, and writing it could damage other text."
    return None


def _load(path: Path) -> ScanResult:
    try:
        return ScanResult.model_validate_json(path.read_bytes())
    except (OSError, ValidationError) as exc:
        raise CommandError(f"{path} is not a Codibis JSON report.") from exc


def _compare(options: argparse.Namespace) -> int:
    result = compare(_load(options.before), _load(options.after))
    if options.output:
        options.output.write_text(render_comparison(result), encoding="utf-8")
    before, after = result.before, result.after
    print(f"Score {before.score} ({before.grade}) -> {after.score} ({after.grade})")
    print(f"{len(result.fixed)} fixed, {len(result.remaining)} still open, {len(result.new)} new")
    if options.output:
        print(f"Report written to {options.output}.")
    return OK


def _rules(_: argparse.Namespace) -> int:
    terminal = Terminal()
    rules = default_rules().rules
    for title, wanted in (("Rules", False), ("Hardening notes (low severity)", True)):
        terminal.line(terminal.paint(title, "bold"))
        for rule in rules:
            if rule.hardening is wanted:
                languages = ", ".join(LANGUAGE_NAMES[item] for item in rule.language)
                severity = terminal.paint(f"{rule.severity.value:9}", rule.severity.value)
                terminal.line(f"  {rule.id:16}{severity}{rule.cwe:9}{rule.name} ({languages})")
        terminal.line()
    return OK


def _serve(options: argparse.Namespace) -> int:
    import uvicorn

    from api.main import create_app
    from api.settings import Settings

    open_to_network = options.host not in _LOOPBACK
    if open_to_network and not options.allow_network:
        raise CommandError(
            f"--host {options.host} lets everybody on your network use this server, and it has no login. "
            "Add --allow-network if you really want that."
        )
    settings = Settings(hosts=["*"]) if open_to_network else Settings()
    address = f"http://{'127.0.0.1' if options.host == '0.0.0.0' else options.host}:{options.port}"
    print(f"{TOOL_NAME} is starting on {address}  (stop with Ctrl+C)")
    if options.open:
        import threading
        import webbrowser

        threading.Timer(1.0, webbrowser.open, [address]).start()
    uvicorn.run(create_app(settings), host=options.host, port=options.port, log_level="warning")
    return OK


# --------------------------------------------------------------------------
# Text report
# --------------------------------------------------------------------------


def _count(number: int, word: str, plural: str = "") -> str:
    return f"{number} {word if number == 1 else plural or word + 's'}"


def _print_result(terminal: Terminal, result: ScanResult, brief: bool) -> None:
    findings = result.open_findings
    for file in dict.fromkeys(finding.file for finding in findings):
        terminal.line(terminal.paint(clean(file), "bold"))
        for finding in sorted((item for item in findings if item.file == file), key=lambda item: item.line):
            _print_finding(terminal, finding, brief)
        terminal.line()
    for issue in result.errors:
        if issue.kind != "unsupported":
            terminal.line(terminal.paint(f"Note: {clean(issue.file)}: {clean(issue.message)}", "dim"))
    skipped = sum(issue.kind == "unsupported" for issue in result.errors)
    if skipped:
        terminal.line(terminal.paint(f"Note: {_count(skipped, 'file')} skipped, because only Python, C and JavaScript are supported.", "dim"))
    if result.summary.suppressed:
        terminal.line(terminal.paint(f"Note: {_count(result.summary.suppressed, 'finding')} suppressed with sca-ignore.", "dim"))
    if result.known:
        known = _count(result.known, "known problem")
        terminal.line(terminal.paint(f"Note: {known} left out, because the baseline report already lists them.", "dim"))
    if not findings:
        terminal.line(terminal.paint("No new vulnerabilities." if result.known else "No vulnerabilities found.", "good"))
    summary = result.summary
    counts = "  ".join(
        terminal.paint(f"{getattr(summary, severity.value)} {severity.value}", severity.value)
        for severity in Severity
        if getattr(summary, severity.value)
    )
    score = terminal.paint(f"Score {result.score}/100, grade {result.grade}", "good" if result.score >= 90 else "bold")
    terminal.line(f"{score}  {counts}".rstrip())
    terminal.line(terminal.paint(f"{_count(result.files_scanned, 'file')} in {result.duration_ms / 1000:.2f} s", "dim"))


def _print_finding(terminal: Terminal, finding: Finding, brief: bool) -> None:
    severity = terminal.paint(f"{finding.severity.value:9}", finding.severity.value)
    title = terminal.paint(finding.name, "bold")
    terminal.line(f"  {finding.line:>4}  {severity}{title}  {finding.cwe}, {finding.confidence.value.lower()} confidence")
    if brief:
        return
    terminal.paragraph(finding.message, 17)
    if len(finding.path) > 1:
        for step in finding.path:
            label = terminal.paint(f"{_LABELS[step.label]:13}", "dim")
            terminal.line(f"{'':17}{label}{step.line:>4}  {clean(step.code)[: terminal.width - 36]}")
    terminal.paragraph(f"Fix: {finding.fix}", 17)
    if finding.autofix.after:
        for line in finding.autofix.after.splitlines():
            terminal.line(f"{'':17}{terminal.paint('+ ' + clean(line), 'good')}")
    terminal.line()


def main(arguments: list[str] | None = None) -> int:
    options = _build_parser().parse_args(arguments)
    commands = {"scan": _scan, "fix": _fix, "compare": _compare, "rules": _rules, "serve": _serve}
    try:
        return commands[options.command](options)
    except CommandError as exc:
        print(f"sca: {clean(str(exc))}", file=sys.stderr)
    except RuleError as exc:
        print(f"sca: a rule file is broken: {clean(str(exc))}", file=sys.stderr)
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
    except OSError as exc:
        print(f"sca: {clean(str(exc))}", file=sys.stderr)
    return ERROR


if __name__ == "__main__":
    sys.exit(main())
