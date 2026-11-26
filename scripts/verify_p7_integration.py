"""Prepare and verify the six public P7 loopback samples with the release CLIs."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("p5")
OUTPUT = Path("review")
MANIFEST = SOURCE / "manifest.json"
INITIAL_HASHES = SOURCE / "sha256.json"
QUEUE = OUTPUT / "queue.sqlite"
REPEATS = 10
SCENARIOS = (
    ("debug-content-exposure", "CONFIRMED", "completed", ""),
    ("unexpected-tcp-port-open", "non_compliant", "completed", ""),
    ("debug-content-exposure", "INSUFFICIENT_EVIDENCE", "partial", "http_wire"),
)
EXPECTED_STATUS = {outcome: status for _, outcome, status, _ in SCENARIOS}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def empty_directory(path):
    path.mkdir(parents=True, exist_ok=True)
    require(not any(path.iterdir()), "use an empty output directory: {}".format(path))


def read_json(path):
    return json.loads(path.read_bytes())


def write_json(path, value):
    path.write_bytes((json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def input_hashes(workdir):
    sources = workdir / SOURCE
    paths = sorted(path for path in sources.rglob("*") if path.is_file())
    return {path.relative_to(workdir).as_posix(): digest(path) for path in paths
            if path not in (workdir / INITIAL_HASHES, workdir / MANIFEST)}


def run_json(workdir, executable, args, expected=0, output=None):
    process = subprocess.run([executable] + args, cwd=str(workdir), capture_output=True, timeout=60)
    if output is not None:
        (workdir / output).write_bytes(process.stdout)
    require(process.returncode == expected, "{} {}: exit {}, expected {}\n{}".format(
        executable, " ".join(args), process.returncode, expected,
        process.stderr.decode("utf-8", errors="replace").strip(),
    ))
    return json.loads(process.stdout)


def prepare(workdir, runner, configs):
    empty_directory(workdir / SOURCE)
    cases = []
    for index in (1, 2):
        database = "p5/p5-{}.sqlite".format(index)
        archives = "p5/originals-{}".format(index)
        for scenario, outcome, status, fault in SCENARIOS:
            args = ["-mode", "execute", "-db", database, "-archives", archives,
                    "-model", str(configs / "p5-demo-threat-model.json"),
                    "-rules", str(configs / "p5-rules.json"), "-scenario", scenario]
            if fault:
                args += ["-fault", fault]
            result = run_json(workdir, runner, args, expected=int(bool(fault)))
            require(result["status"] == status and result["decision"]["outcome"] == outcome,
                    "unexpected capture status or outcome for {} in {}".format(scenario, database))
            cases.append({"database": database, "task_id": result["task_id"], "outcome": outcome})
    write_json(workdir / MANIFEST, {"cases": cases})
    hashes = input_hashes(workdir)
    require(len(hashes) == 22, "expected 2 P5 databases and 20 archive files")
    write_json(workdir / INITIAL_HASHES, hashes)
    return {"prepared": len(cases), "manifest": MANIFEST.as_posix(), "hashed_input_files": len(hashes)}


def verify_list(workdir, runner, cases):
    databases = {}
    for case in cases:
        databases.setdefault(case["database"], {})[case["task_id"]] = (
            EXPECTED_STATUS[case["outcome"]], case["outcome"],
        )
    for database, expected in databases.items():
        listed = run_json(workdir, runner, ["-mode", "list", "-db", database])
        actual = {row["task_id"]: (row["status"], row["outcome"]) for row in listed}
        require(len(listed) == len(expected) and actual == expected,
                "P5 list status or outcome mismatch for {}".format(database))


def verify_originals(workdir, report, replay, initial_hashes):
    originals = []
    for step in report["steps"]:
        require(len(step["evidence"]) == 1, "expected one original per P5 step")
        ref = step["evidence"][0]
        path = PurePosixPath(ref["path"])
        require(ref["path"] == path.as_posix() and path.parts[:1] == ("p5",) and ".." not in path.parts,
                "nonportable evidence path: {}".format(ref["path"]))
        sha256 = initial_hashes.get(path.as_posix())
        require(sha256 == ref["sha256"], "original SHA-256 mismatch: {}".format(path))
        expected_id = "{}-{}".format(report["task_id"], step["source"])
        require(ref["evidence_id"] == expected_id, "evidence ID mismatch: {}".format(path))
        member = "observation" if step["source"] == "tcp_listener" else "http"
        original = read_json(workdir / path)
        require(ref["pointer"] == "#/" + member and isinstance(original.get(member), dict),
                "invalid evidence pointer: {}".format(path))
        originals.append(ref)
    require(originals == replay["verified_originals"], "report and replay originals differ")
    require(len(originals) == (1 if replay["stored_outcome"] == "non_compliant" else 2),
            "unexpected number of original evidence references")


def verify_p5(workdir, runner, case, initial_hashes):
    task_id, database, outcome = case["task_id"], case["database"], case["outcome"]
    flags = ["-db", database, "-task", task_id]
    report = run_json(workdir, runner, ["-mode", "report"] + flags)
    require(report["task_id"] == task_id and report["status"] == EXPECTED_STATUS[outcome]
            and report["decision"]["outcome"] == outcome, "P5 report mismatch: {}".format(task_id))
    replay = run_json(workdir, runner, ["-mode", "replay"] + flags)
    require(replay["mode"] == "recomputed" and replay["task_id"] == task_id
            and replay["recorded_run_status"] == report["status"]
            and replay["stored_outcome"] == outcome and replay["matches_stored"] is True,
            "P5 replay metadata mismatch: {}".format(task_id))
    fields = ("rule_id", "outcome", "reason_code", "reason", "expected", "observed")
    require(all(replay["decision"].get(field) == report["decision"].get(field) for field in fields),
            "P5 replay decision mismatch: {}".format(task_id))
    verify_originals(workdir, report, replay, initial_hashes)
    return replay


def verify_queue(workdir, runner, cases, replays):
    queue_flags = ["-review-db", QUEUE.as_posix()]
    submitted = []
    for case in cases:
        review = run_json(workdir, runner, ["-mode", "submit", "-db", case["database"],
                          "-task", case["task_id"]] + queue_flags)
        require(review["status"] == "queued" and review["source_task_id"] == case["task_id"]
                and Path(review["source_database"]) == workdir / case["database"],
                "P6 submission mismatch: {}".format(case["task_id"]))
        queued = run_json(workdir, runner, ["-mode", "status", "-task", review["task_id"]] + queue_flags)
        require(queued == review, "P6 queued status mismatch: {}".format(review["task_id"]))
        submitted.append(review["task_id"])
    completed = []
    for task_id, replay in zip(submitted, replays):
        ran = run_json(workdir, runner, ["-mode", "run-next"] + queue_flags)
        require(ran is not None and ran["task_id"] == task_id and ran["status"] == "completed"
                and ran["result"] == replay, "P6 result mismatch: {}".format(task_id))
        status = run_json(workdir, runner, ["-mode", "status", "-task", task_id] + queue_flags)
        require(status == ran, "P6 completed status mismatch: {}".format(task_id))
        completed.append(status)
    require(run_json(workdir, runner, ["-mode", "run-next"] + queue_flags) is None, "P6 queue did not drain")
    write_json(workdir / OUTPUT / "reviews.json", completed)
    return completed


def verify_comparison(workdir, compare, cases, initial_hashes):
    comparison = run_json(workdir, compare, ["-manifest", MANIFEST.as_posix(), "-repeat", str(REPEATS)],
                          output=OUTPUT / "comparison.json")
    summary = comparison["summary"]
    expected_outcomes = {outcome: 2 * REPEATS for outcome in EXPECTED_STATUS}
    require(comparison["accepted"] and comparison["workers"] == 1 and comparison["repetitions"] == REPEATS
            and comparison["inputs"] == cases and len(comparison["trials"]) == REPEATS
            and summary["matched"] == summary["comparisons"] == 6 * REPEATS
            and summary["matched_outcomes"] == expected_outcomes, "P7 comparison did not match 60/60")
    for key in ("sha256_before", "sha256_after"):
        actual = {entry["path"]: entry["sha256"] for entry in comparison[key]}
        require(actual == initial_hashes and comparison["input_integrity"], "P7 {} mismatch".format(key))
    return comparison


def verify(workdir, runner, compare):
    cases = read_json(workdir / MANIFEST)["cases"]
    databases = {case["database"] for case in cases}
    identities = {(case["database"], case["task_id"]) for case in cases}
    require(len(cases) == len(identities) == 6 and databases == {"p5/p5-1.sqlite", "p5/p5-2.sqlite"},
            "expected six distinct cases in the two prepared P5 databases")
    initial = read_json(workdir / INITIAL_HASHES)
    require(len(initial) == 22 and input_hashes(workdir) == initial, "P5 inputs have changed since preparation")
    empty_directory(workdir / OUTPUT)
    try:
        verify_list(workdir, runner, cases)
        replays = [verify_p5(workdir, runner, case, initial) for case in cases]
        reviews = verify_queue(workdir, runner, cases, replays)
        comparison = verify_comparison(workdir, compare, cases, initial)
    finally:
        after = input_hashes(workdir)
        write_json(workdir / OUTPUT / "sha256-after.json", after)
    require(after == initial, "P5 inputs changed during verification")
    rows = []
    for case, replay, review in zip(cases, replays, reviews):
        rows.append(dict(case, recorded_run_status=replay["recorded_run_status"],
                         stored_outcome=replay["stored_outcome"], recomputed_outcome=replay["decision"]["outcome"],
                         matches_stored=replay["matches_stored"], verified_originals=replay["verified_originals"],
                         review_task_id=review["task_id"], review_status=review["status"]))
    summary = {"accepted": True, "go_version": comparison["go_version"], "goos": comparison["goos"],
               "goarch": comparison["goarch"], "p5_databases": len(databases), "cases": rows,
               "queue": QUEUE.as_posix(), "p7_matched": comparison["summary"]["matched"],
               "p7_comparisons": comparison["summary"]["comparisons"], "hashed_input_files": len(initial)}
    write_json(workdir / OUTPUT / "summary.json", summary)
    return summary


def executable(value):
    path = shutil.which(value)
    require(path is not None, "executable not found: {}".format(value))
    return str(Path(path).resolve())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare_parser = commands.add_parser("prepare", help="generate the two disposable P5 archive libraries")
    verify_parser = commands.add_parser("verify", help="verify P5, P6 and P7 using the prepared source files")
    for command in (prepare_parser, verify_parser):
        command.add_argument("--workdir", type=Path, required=True, help="working directory containing p5/ and review/")
        command.add_argument("--runner", default="verax-threat-run", help="P5/P6 CLI executable path or name")
    prepare_parser.add_argument("--configs", type=Path, default=ROOT / "configs", help="P5 sample configuration directory")
    verify_parser.add_argument("--compare", default="verax-p7-compare", help="P7 CLI executable path or name")
    args = parser.parse_args()
    try:
        workdir, runner = args.workdir.resolve(), executable(args.runner)
        if args.command == "prepare":
            result = prepare(workdir, runner, args.configs.resolve())
        else:
            result = verify(workdir, runner, executable(args.compare))
        print(json.dumps(result, ensure_ascii=True, indent=2))
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        print("P7 integration: {}".format(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
