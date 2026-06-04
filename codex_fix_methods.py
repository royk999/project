#!/usr/bin/env python3
"""
Usage:
  ./codex_fix_methods.py                 # recommended: sequential per-method run
  ./codex_fix_methods.py --jobs 3         # limited parallel run
  ./codex_fix_methods.py --mode all       # one Codex agent handles every method
  ./codex_fix_methods.py --dry-run        # print commands/prompts without running Codex
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import subprocess
import sys
import threading
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent
METHODS_DIR = PROJECT_ROOT / "src" / "lib" / "methods"
RUNS_DIR = PROJECT_ROOT / ".codex_method_runs"
CHECKLIST_PATH = PROJECT_ROOT / "method_checklist.tsv"
CHECKLIST_COLUMNS = ("method", "codex_check", "codex_modified", "human_check")
CHECKLIST_LOCK = threading.Lock()


METHOD_PROMPT_TEMPLATE = """\
You are Codex CLI running non-interactively inside this repository.

Task: fix the TCG Storage / Opal SSD method implementation for:
- Method file: {method_path}
- Method name hint: {method_name}

Context:
- This project predicts whether SSD/Opal command traces pass or fail.
- Method rules live in src/lib/methods.
- Shared state/model behavior lives in src/lib/state.py, src/lib/models.py, src/lib/engine.py, and src/lib/commands.
- Ground-truth behavior is documented under artifacts/documents/core and artifacts/documents/opal.
- Testcases and labels live under dataset; evaluate.py scores the implementation.

Main bug class to hunt:
- Many methods appear to mishandle cases where the expected output status is not success.
- A failing method invocation must not apply success-only state mutations.
- A method must return the correct failure status/result shape for invalid invoking IDs, bad sessions, missing objects, invalid args, unsupported rows/columns, access-control failures, auth/session failures, locking/range failures, and spec-defined precondition failures.

What to do:
1. Read the target method implementation and the local method/base patterns before editing.
2. Search the docs for the method name and related table/object behavior.
3. Inspect matching dataset cases for the method, especially examples whose output status_codes are FAIL or non-success.
4. If the target method has no concrete, defensible problem after review, pass it without editing.
5. Patch only the target file when you found a real issue; do not make unrelated cleanup.
6. Preserve existing architecture, naming, dataclasses, return formats, and deterministic behavior.
7. If the method should be a no-op for an unsupported feature, encode that deliberately and consistently with the existing engine.
8. Run focused validation after editing. At minimum, run a syntax/import check. Run evaluate.py if the change is meaningful and time permits.

Hard constraints:
- Do not ask the user any questions. Make the best defensible engineering choice and continue.
- Do not edit files outside {method_path}.
- Do not edit datasets, labels, generated score/prediction files, pyproject.toml, or docs.
- Do not rewrite broad shared infrastructure from this per-method task.
- If you cannot improve the target, leave it unchanged and explain why in your final response.

Finish with:
- Files changed.
- What behavior you fixed.
- Validation command results.
- Any known residual risk.
"""


ALL_METHODS_PROMPT_TEMPLATE = """\
You are Codex CLI running non-interactively inside this repository.

Task: audit and fix every concrete TCG Storage / Opal SSD method implementation in src/lib/methods.

Target files:
{method_list}

Context:
- This project predicts whether SSD/Opal command traces pass or fail.
- Method rules live in src/lib/methods.
- Shared state/model behavior lives in src/lib/state.py, src/lib/models.py, src/lib/engine.py, and src/lib/commands.
- Ground-truth behavior is documented under artifacts/documents/core and artifacts/documents/opal.
- Testcases and labels live under dataset; evaluate.py scores the implementation.

Main bug class to hunt:
- Methods appear to mishandle cases where the expected output status is not success.
- A failing method invocation must not apply success-only state mutations.
- A method must return the correct failure status/result shape for invalid invoking IDs, bad sessions, missing objects, invalid args, unsupported rows/columns, access-control failures, auth/session failures, locking/range failures, and spec-defined precondition failures.

What to do:
1. Build a quick map of all method files and their Rule.name values.
2. Compare implementations against local patterns, artifacts/documents/core, artifacts/documents/opal, and dataset examples.
3. Prioritize high-impact bugs that explain non-success expected outputs and scoring mismatches.
4. If a method has no concrete, defensible problem after review, pass it without editing.
5. Patch only method-rule code under src/lib/methods when you found a real issue.
6. Preserve existing architecture, naming, dataclasses, return formats, and deterministic behavior.
7. Avoid unrelated refactors. Prefer narrow, testable fixes.
8. Run focused validation after editing. At minimum, run a syntax/import check. Run evaluate.py if feasible, then inspect mismatches if scores remain low.

Hard constraints:
- Do not ask the user any questions. Make the best defensible engineering choice and continue.
- Do not edit files outside the Target files list above.
- Do not edit datasets, labels, generated score/prediction files, pyproject.toml, or docs.
- Do not delete existing user work.
- If a file is already correct, leave it unchanged.

Finish with:
- Files changed.
- What behavior you fixed.
- Validation command results.
- Any known residual risk.
"""


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Codex CLI over src/lib/methods with a stronger fixing prompt."
    )
    parser.add_argument(
        "--mode",
        choices=("per-method", "all"),
        default="per-method",
        help=(
            "per-method runs one Codex exec per method file; all runs one Codex exec "
            "with every method file in one prompt."
        ),
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=1,
        help="Number of concurrent Codex agents in per-method mode. Use 1 for sequential.",
    )
    parser.add_argument(
        "--method",
        action="append",
        default=[],
        help=(
            "Limit to one method stem or filename. Repeatable, e.g. "
            "--method start_session --method get.py"
        ),
    )
    parser.add_argument(
        "--include-base",
        action="store_true",
        help="Also include src/lib/methods/base.py in the target list.",
    )
    parser.add_argument(
        "--model",
        help="Optional Codex model override, passed to codex exec --model.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the commands and prompt targets without launching Codex.",
    )
    return parser.parse_args()


def method_files(include_base: bool) -> list[Path]:
    ignored = {"__init__.py"}
    if not include_base:
        ignored.add("base.py")
    return sorted(
        path
        for path in METHODS_DIR.glob("*.py")
        if path.is_file() and path.name not in ignored
    )


def read_checklist() -> dict[str, dict[str, str]]:
    if not CHECKLIST_PATH.exists():
        return {}

    lines = CHECKLIST_PATH.read_text(encoding="utf-8").splitlines()
    if not lines:
        return {}

    header = lines[0].split("\t")
    has_header = header and header[0] == "method"
    data_lines = lines[1:] if has_header else lines
    try:
        codex_check_index = header.index("codex_check") if has_header else 1
    except ValueError:
        codex_check_index = 1
    try:
        codex_modified_index = header.index("codex_modified") if has_header else -1
    except ValueError:
        codex_modified_index = -1
    try:
        human_check_index = header.index("human_check") if has_header else 2
    except ValueError:
        human_check_index = 2

    rows: dict[str, dict[str, str]] = {}
    for line in data_lines:
        if not line.strip():
            continue
        parts = line.split("\t")
        method = parts[0] if parts else ""
        if not method:
            continue
        codex_check = parts[codex_check_index] if codex_check_index < len(parts) else ""
        codex_modified = (
            parts[codex_modified_index]
            if 0 <= codex_modified_index < len(parts)
            else ""
        )
        human_check = parts[human_check_index] if human_check_index < len(parts) else ""

        if codex_check == "x":
            codex_check = "o"
        rows[method] = {
            "codex_check": codex_check,
            "codex_modified": codex_modified,
            "human_check": human_check,
        }
    return rows


def write_checklist(methods: list[str], rows: dict[str, dict[str, str]]) -> None:
    lines = ["\t".join(CHECKLIST_COLUMNS)]
    for method in methods:
        row = rows.get(method, {})
        lines.append(
            "\t".join(
                (
                    method,
                    row.get("codex_check", ""),
                    row.get("codex_modified", ""),
                    row.get("human_check", ""),
                )
            )
        )
    CHECKLIST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def sync_checklist(paths: list[Path]) -> None:
    methods = [path.stem for path in paths]
    with CHECKLIST_LOCK:
        rows = read_checklist()
        write_checklist(methods, rows)


def mark_codex_checked(modified_by_method: dict[str, bool]) -> None:
    checklist_methods = [path.stem for path in method_files(include_base=False)]
    checklist_set = set(checklist_methods)
    updated = [
        method for method in modified_by_method
        if method in checklist_set
    ]
    if not updated:
        return

    with CHECKLIST_LOCK:
        rows = read_checklist()
        for method in updated:
            row = rows.setdefault(method, {})
            row["codex_check"] = "o"
            row["codex_modified"] = "o" if modified_by_method[method] else "x"
        write_checklist(checklist_methods, rows)
    print(f"[codex-fix] codex_check updated: {', '.join(updated)}")


def unchecked_paths(paths: list[Path]) -> tuple[list[Path], list[Path]]:
    rows = read_checklist()
    selected: list[Path] = []
    skipped: list[Path] = []
    for path in paths:
        if rows.get(path.stem, {}).get("codex_check") == "o":
            skipped.append(path)
        else:
            selected.append(path)
    return selected, skipped


def file_digest(path: Path) -> str:
    if not path.exists():
        return ""
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def filter_methods(paths: list[Path], filters: list[str]) -> list[Path]:
    if not filters:
        return paths

    wanted = {item[:-3] if item.endswith(".py") else item for item in filters}
    selected = [path for path in paths if path.stem in wanted or path.name in wanted]
    missing = sorted(wanted - {path.stem for path in selected} - {path.name for path in selected})
    if missing:
        names = ", ".join(missing)
        raise SystemExit(f"Unknown method filter(s): {names}")
    return selected


def relative(path: Path) -> str:
    return path.relative_to(PROJECT_ROOT).as_posix()


def codex_command(output_file: Path, model: str | None) -> list[str]:
    command = [
        "codex",
        "exec",
        "--cd",
        str(PROJECT_ROOT),
        "--sandbox",
        "danger-full-access",
        "--dangerously-bypass-approvals-and-sandbox",
        "--color",
        "never",
        "--output-last-message",
        str(output_file),
    ]
    if model:
        command.extend(["--model", model])
    command.append("-")
    return command


def run_codex(
    name: str,
    prompt: str,
    run_dir: Path,
    model: str | None,
    dry_run: bool,
    checked_paths: list[Path],
) -> int:
    stdout_path = run_dir / f"{name}.stdout.log"
    final_path = run_dir / f"{name}.final.md"
    command = codex_command(final_path, model)

    print(f"[codex-fix] starting {name}")
    print(f"[codex-fix] log: {relative(stdout_path)}")
    print("[codex-fix] command:", " ".join(command[:-1]), "-")

    if dry_run:
        prompt_path = run_dir / f"{name}.prompt.txt"
        prompt_path.write_text(prompt, encoding="utf-8")
        print(f"[codex-fix] dry-run prompt: {relative(prompt_path)}")
        return 0

    before = {path.stem: file_digest(path) for path in checked_paths}
    with stdout_path.open("w", encoding="utf-8") as stdout:
        completed = subprocess.run(
            command,
            cwd=PROJECT_ROOT,
            input=prompt,
            text=True,
            stdout=stdout,
            stderr=subprocess.STDOUT,
            check=False,
        )

    print(f"[codex-fix] finished {name} rc={completed.returncode}")
    if completed.returncode == 0:
        modified_by_method = {
            path.stem: before.get(path.stem, "") != file_digest(path)
            for path in checked_paths
        }
        mark_codex_checked(modified_by_method)
    return completed.returncode


def run_per_method(
    paths: list[Path],
    run_dir: Path,
    jobs: int,
    model: str | None,
    dry_run: bool,
) -> int:
    prompts = []
    for path in paths:
        prompt = METHOD_PROMPT_TEMPLATE.format(
            method_path=relative(path),
            method_name=path.stem,
        )
        prompts.append((path.stem, prompt, path))

    if jobs <= 1:
        return max(
            run_codex(name, prompt, run_dir, model, dry_run, [path])
            for name, prompt, path in prompts
        )

    print(f"[codex-fix] running {len(prompts)} Codex agents with jobs={jobs}")
    rc = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
        futures = [
            executor.submit(run_codex, name, prompt, run_dir, model, dry_run, [path])
            for name, prompt, path in prompts
        ]
        for future in concurrent.futures.as_completed(futures):
            rc = max(rc, future.result())
    return rc


def run_all_methods(
    paths: list[Path],
    run_dir: Path,
    model: str | None,
    dry_run: bool,
) -> int:
    method_list = "\n".join(f"- {relative(path)}" for path in paths)
    prompt = ALL_METHODS_PROMPT_TEMPLATE.format(method_list=method_list)
    return run_codex("all-methods", prompt, run_dir, model, dry_run, paths)


def create_run_dir() -> Path:
    timestamp = dt.datetime.now(dt.UTC).strftime("%Y%m%d-%H%M%S")
    for suffix in range(1000):
        name = timestamp if suffix == 0 else f"{timestamp}-{suffix:03d}"
        run_dir = RUNS_DIR / name
        try:
            run_dir.mkdir(parents=True, exist_ok=False)
            return run_dir
        except FileExistsError:
            continue
    raise RuntimeError(f"Could not create a unique run directory under {RUNS_DIR}")


def main() -> int:
    args = parse_args()
    if args.jobs < 1:
        raise SystemExit("--jobs must be >= 1")

    sync_checklist(method_files(include_base=False))

    paths = filter_methods(method_files(args.include_base), args.method)
    paths, skipped_paths = unchecked_paths(paths)
    if skipped_paths:
        skipped = ", ".join(path.stem for path in skipped_paths)
        print(f"[codex-fix] skipped already checked: {skipped}")
    if not paths:
        print("[codex-fix] no unchecked method files selected.")
        return 0

    run_dir = create_run_dir()

    print(f"[codex-fix] selected {len(paths)} method file(s)")
    print(f"[codex-fix] checklist: {relative(CHECKLIST_PATH)}")
    print(f"[codex-fix] run dir: {relative(run_dir)}")

    if args.mode == "all":
        if args.jobs != 1:
            print("[codex-fix] --jobs is ignored in --mode all")
        return run_all_methods(paths, run_dir, args.model, args.dry_run)

    return run_per_method(paths, run_dir, args.jobs, args.model, args.dry_run)


if __name__ == "__main__":
    sys.exit(main())
