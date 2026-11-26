"""Archive the fixed loopback demo's two observations and verify offline replay."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
RULE = "web-debug-not-exposed"
TEMPLATE = "templates/demo-debug.yaml"
TEMPLATE_ID = "veraxcore-debug-exposure"
SOURCES = ("nuclei", "http")
WINDOW_SECONDS = 30
HTTP_THROW = "P3 test: HTTP collector raised after saving the response"
NUCLEI_STUB = b"P3 test: Nuclei stub wrote partial output before timeout\n"
CURL_WRITEOUT = ('{"status":"%{http_code}","ip":"%{remote_ip}",'
                 '"port":"%{remote_port}","redirects":"%{num_redirects}",'
                 '"body_bytes":"%{size_download}"}\n')
EXPECTED = {
    True: ("CONFIRMED", "both_positive", "POSITIVE"),
    False: ("NO_FINDING", "both_negative", "NEGATIVE"),
}


def now():
    return datetime.now(timezone.utc).isoformat()


def error_text(error):
    return "{}: {}".format(type(error).__name__, error)


def save_json(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def read_json(path):
    return json.loads(path.read_bytes())


def url(endpoint):
    return "http://{}:{}".format(endpoint["host"], endpoint["port"])


def capture(meta, argv, stdout_path, stderr_path, timeout, env=None):
    """Write streams directly to their own files, including output before a timeout."""
    meta.update(argv=argv, timeout_seconds=timeout, pid=None, exit_code=None,
                execution_status="failed", failure_reason=None)
    try:
        with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
            meta["started_at"] = now()
            child = subprocess.Popen(argv, cwd=ROOT, env=env, stdout=stdout, stderr=stderr)
            meta["pid"] = child.pid
            try:
                child.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                meta.update(execution_status="timeout", failure_reason="timed out after {} s".format(timeout))
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
                meta.update(exit_code=child.returncode, finished_at=now())
            if meta["execution_status"] != "timeout":
                if child.returncode == 0:
                    meta["execution_status"] = "success"
                else:
                    meta["failure_reason"] = "process exited {}".format(child.returncode)
    except Exception as error:
        meta.update(execution_status="failed", failure_reason=error_text(error))
        if meta.get("started_at") and not meta.get("finished_at"):
            meta["finished_at"] = now()


def listener_snapshot(netstat, endpoint, child):
    address = "{}:{}".format(endpoint["host"], endpoint["port"])
    wildcard = "0.0.0.0:{}".format(endpoint["port"])
    output = subprocess.run([netstat, "-ano", "-p", "TCP"], cwd=ROOT, check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3).stdout
    listeners = []
    for line in output.splitlines():
        fields = line.split()
        # A listening TCP IPv4 row has no remote endpoint, regardless of OS language.
        if (len(fields) == 5 and fields[0] == b"TCP" and fields[2] == b"0.0.0.0:0"
                and fields[1] in (address.encode("ascii"), wildcard.encode("ascii"))):
            listeners.append({"row": line.decode("ascii", errors="replace"), "pid": int(fields[4]),
                              "local_address": fields[1].decode("ascii")})
    owned = (child.poll() is None and len(listeners) == 1
             and (listeners[0]["local_address"], listeners[0]["pid"]) == (address, child.pid))
    return {"checked_at": now(), "listeners": listeners, "owned_by_demo": owned}


def collect_nuclei(meta, directory, tool, fault):
    plan = {"template_id": TEMPLATE_ID, "template_path": TEMPLATE, "endpoint": meta["endpoint"]}
    argv = [tool, "-u", url(meta["endpoint"]), "-t", TEMPLATE, "-tags", "veraxcore-demo",
            "-id", TEMPLATE_ID, "-jsonl", "-stats-json", "-stats-interval", "1", "-nc",
            "-duc", "-ni", "-no-stdin", "-timeout", "3", "-retries", "0", "-dr"]
    save_json(directory / "nuclei.plan.json", {
        "plan": plan, "argv": argv, "cwd": str(ROOT), "request_count": 1,
        "template_sha256": hashlib.sha256((ROOT / TEMPLATE).read_bytes()).hexdigest(),
    })
    env = {name: value for name, value in os.environ.items()
           if not name.upper().endswith("_PROXY")
           and not name.upper().startswith(("NUCLEI_", "PDCP_", "PROJECTDISCOVERY_"))}
    runtime = directory / "nuclei-runtime"
    for name, subdir in {"APPDATA": "config", "XDG_CONFIG_HOME": "config",
                         "LOCALAPPDATA": "cache", "XDG_CACHE_HOME": "cache",
                         "HOME": "home", "USERPROFILE": "home"}.items():
        path = runtime / subdir
        path.mkdir(parents=True, exist_ok=True)
        env[name] = str(path)
    config = runtime / "config" / "nuclei"
    config.mkdir()
    (config / ".nuclei-ignore").write_bytes(b"{}\n")

    timeout = 12
    if fault == "nuclei":
        meta["test_stub"] = True
        stub = ("import sys, time; sys.stdout.buffer.write({0!r}); sys.stdout.flush(); "
                "sys.stderr.buffer.write({0!r}); sys.stderr.flush(); time.sleep(30)").format(NUCLEI_STUB)
        argv = [sys.executable, "-c", stub]
        timeout = 2
    capture(meta, argv, directory / "nuclei.stdout", directory / "nuclei.stderr", timeout, env)
    if meta["pid"] is not None:
        meta.update(observed_at=meta["finished_at"], observed_at_event="process_finished")


def http_transfer(path):
    transfer = read_json(path)
    return {"status_code": int(transfer["status"]),
            "peer": [transfer["ip"], int(transfer["port"] or 0)],
            "redirected": int(transfer["redirects"]) != 0,
            "body_bytes": int(transfer["body_bytes"])}


def collect_http(meta, directory, tool, fault):
    endpoint = meta["endpoint"]
    body_path = directory / "http.body"
    headers_path = directory / "http.headers"
    argv = [tool, "--disable", "--noproxy", "*", "--proto", "=http", "--no-location",
            "--silent", "--show-error", "--connect-timeout", "3", "--max-time", "5",
            "--dump-header", str(headers_path), "--output", str(body_path), "--write-out", CURL_WRITEOUT,
            "--request", endpoint["method"], url(endpoint) + endpoint["path"]]
    stdout_path = directory / "http.stdout"
    capture(meta, argv, stdout_path, directory / "http.stderr", 7)
    meta.update(redirected=None, status_code=0, body_complete=False)
    if meta["exit_code"] == 28:
        meta.update(execution_status="timeout", failure_reason="curl timed out (exit 28)")
    # curl emits transfer metadata even when the response body is incomplete.
    try:
        transfer = http_transfer(stdout_path)
        meta.update(transfer)
        if transfer["status_code"] > 0:
            meta.update(observed_at=meta["finished_at"], observed_at_event="response_capture_finished")
        if meta["execution_status"] != "success":
            return
        status_line = headers_path.read_bytes().splitlines()[0].split()
        if (transfer["peer"] != [HOST, endpoint["port"]] or not status_line[0].startswith(b"HTTP/")
                or int(status_line[1]) != transfer["status_code"] or body_path.stat().st_size != transfer["body_bytes"]):
            raise ValueError("curl response metadata does not match the peer, headers or body")
        meta["body_complete"] = True
    except Exception as error:
        if meta["execution_status"] == "success":
            raise
        meta["response_metadata_error"] = error_text(error)
    if fault == "http" and meta["execution_status"] == "success":
        raise RuntimeError(HTTP_THROW)


def collect(source, directory, instance, tools, fault):
    meta = {"batch_id": directory.name, "source": source, "endpoint": instance["endpoint"],
            "demo_pid": instance["demo_pid"], "started_at": None, "finished_at": None,
            "observed_at": None, "exit_code": None, "execution_status": "failed",
            "synthetic": fault is not None}
    try:
        collector = collect_nuclei if source == "nuclei" else collect_http
        collector(meta, directory, tools[source], fault)
    except Exception as error:
        meta.update(execution_status="failed", failure_reason=error_text(error))
    finally:
        save_json(directory / (source + ".json"), meta)


def run_demo(directory, demo, tools, debug, fault, errors):
    with socket.socket() as reservation:
        reservation.bind((HOST, 0))
        port = reservation.getsockname()[1]
    endpoint = {"scheme": "http", "host": HOST, "port": port, "method": "GET", "path": "/debug"}
    argv = [str(demo), "-listen", "{}:{}".format(HOST, port)]
    if debug:
        argv.append("-debug")
    instance = {"batch_id": directory.name, "endpoint": endpoint, "demo_argv": argv,
                "debug_enabled": debug, "synthetic": fault is not None, "fault_test": fault}
    child = None
    try:
        with (directory / "demo.stdout").open("wb") as stdout, (directory / "demo.stderr").open("wb") as stderr:
            instance["demo_started_at"] = now()
            child = subprocess.Popen(argv, cwd=ROOT, stdout=stdout, stderr=stderr)
        instance["demo_pid"] = child.pid
        save_json(directory / "instance.json", instance)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline and child.poll() is None:
            instance["listener_before"] = listener_snapshot(tools["netstat"], endpoint, child)
            if instance["listener_before"]["owned_by_demo"]:
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("the demo did not acquire the selected loopback listener")
        save_json(directory / "instance.json", instance)
        for source in SOURCES:
            try:
                collect(source, directory, instance, tools, fault)
            except Exception as error:
                errors.append("{} archive: {}".format(source, error_text(error)))
        instance["listener_after"] = listener_snapshot(tools["netstat"], endpoint, child)
    except Exception as error:
        errors.append("demo: " + error_text(error))
    finally:
        if child is not None:
            try:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=5)
                instance.update(demo_exit_code=child.returncode, demo_stopped_at=now())
            except Exception as error:
                errors.append("demo cleanup: " + error_text(error))
        save_json(directory / "instance.json", instance)
    return instance


def load_record(directory, instance, index, source):
    """Build a replay record from the original files, marking missing data incomplete."""
    errors = []

    def read(filename, load):
        try:
            return load(directory / filename)
        except (KeyError, OSError, TypeError, ValueError) as error:
            errors.append("{}: {}".format(filename, error_text(error)))
            return None

    def read_text(path):
        return path.read_bytes().decode("utf-8")

    meta = read(source + ".json", read_json) or {}
    record = {"source": source, "rule_id": RULE, "batch_id": directory.name,
              "evidence_id": directory.name + "-" + source, "raw_ref": "#/records/{}/{}".format(index, source),
              "observed_at": meta.get("observed_at") or "", "endpoint": instance["endpoint"]}
    binding = (meta.get("batch_id") == directory.name and meta.get("source") == source
               and meta.get("endpoint") == instance["endpoint"] and meta.get("demo_pid") == instance.get("demo_pid")
               and instance.get("demo_pid") is not None)
    if meta and not binding:
        errors.append("collector metadata does not match the batch, endpoint or demo PID")
    if source == "nuclei":
        plan = read("nuclei.plan.json", read_json) or {}
        archive = {"plan": plan.get("plan", {}), "exit_code": meta.get("exit_code"),
                   "stdout": read("nuclei.stdout", read_text), "stderr": read("nuclei.stderr", read_text)}
    else:
        body = read("http.body", read_text)
        headers = read("http.headers", Path.read_bytes)
        transfer = read("http.stdout", http_transfer)
        read("http.stderr", Path.read_bytes)
        if meta.get("body_complete") and (not headers or body is None
                                          or len(body.encode("utf-8")) != meta.get("body_bytes")
                                          or not transfer or any(meta.get(key) != value for key, value in transfer.items())):
            errors.append("HTTP response headers, body or transfer metadata do not match the capture")
        archive = {"status_code": meta.get("status_code", 0), "body": body,
                   "body_complete": bool(meta.get("body_complete")), "redirected": meta.get("redirected")}
    archive["execution_status"] = meta.get("execution_status", "failed")
    if errors and archive["execution_status"] == "success":
        archive["execution_status"] = "failed"
    if meta:
        record[source] = archive
    return record, meta, binding, errors


def comparison_window(records, captures):
    window = {"limit_seconds": WINDOW_SECONDS, "observed_gap_seconds": None,
              "collection_span_seconds": None, "passed": False}
    try:
        observed = [datetime.fromisoformat(record["observed_at"]) for record in records]
        starts = [datetime.fromisoformat(meta["started_at"]) for meta in captures]
        ends = [datetime.fromisoformat(meta["finished_at"]) for meta in captures]
        window["observed_gap_seconds"] = abs((observed[1] - observed[0]).total_seconds())
        window["collection_span_seconds"] = (max(ends) - min(starts)).total_seconds()
        window["passed"] = (all(start <= instant <= end for start, instant, end in zip(starts, observed, ends))
                            and 0 <= window["collection_span_seconds"] <= WINDOW_SECONDS)
    except (KeyError, TypeError, ValueError):
        pass
    return window


def reference_found(entries, record, **expected):
    reference = {key: record[key] for key in ("source", "evidence_id", "raw_ref")}
    reference.update(expected)
    return sum(all(item.get(key) == value for key, value in reference.items()) for item in entries) == 1


def run_batch(directory, binaries, tools, debug, fault):
    errors = []
    instance = run_demo(directory, binaries["demo"], tools, debug, fault, errors)
    rows = [load_record(directory, instance, index, source) for index, source in enumerate(SOURCES)]
    records = [row[0] for row in rows]
    synthetic = fault is not None
    input_path = directory / "replay.input.json"
    save_json(input_path, {"synthetic": synthetic, "records": records})
    execution = {}
    stdout = directory / "replay.stdout.json"
    capture(execution, [str(binaries["verax-replay"]), "-input", str(input_path)],
            stdout, directory / "replay.stderr", 10)
    save_json(directory / "replay.execution.json", execution)
    try:
        report = read_json(stdout)
        if (not isinstance(report, dict) or any(not isinstance(report.get(key), list)
                or any(not isinstance(entry, dict) for entry in report[key])
                for key in ("evidence", "excluded_evidence"))):
            raise ValueError("replay did not emit a report with evidence and exclusion lists")
    except (OSError, ValueError) as error:
        errors.append("replay stdout: " + error_text(error))
        report = {}

    outcome, reason, polarity = EXPECTED[debug]
    collectors = {}
    disk_input = read_json(input_path)
    evidence = report.get("evidence", [])
    excluded = report.get("excluded_evidence", [])
    for index, source in enumerate(SOURCES):
        record, meta, binding, archive_errors = load_record(directory, instance, index, source)
        pointer = "#/records/{}/{}".format(index, source)
        disk_record = disk_input["records"][index]
        raw_verified = (binding and not archive_errors and disk_record == record
                        and disk_record["raw_ref"] == pointer and disk_record.get(source) is not None)
        collectors[source] = {
            "status": record.get(source, {}).get("execution_status", "failed"),
            "failure_reason": meta.get("failure_reason"), "archive_errors": archive_errors,
            "raw_ref": pointer, "raw_ref_verified": raw_verified,
            "evidence_ref_verified": raw_verified and reference_found(evidence, disk_record),
            "expected_polarity_verified": reference_found(evidence, disk_record, polarity=polarity),
            "excluded_ref_verified": reference_found(excluded, disk_record, record_index=index),
        }
    same_instance = (all(row[2] for row in rows) and "demo_stopped_at" in instance
                     and all(instance.get("listener_" + phase, {}).get("owned_by_demo") for phase in ("before", "after")))
    same_endpoint = (all(record["endpoint"] == instance["endpoint"] for record in records)
                     and records[0].get("nuclei", {}).get("plan", {}).get("endpoint") == instance["endpoint"]
                     and rows[1][1].get("peer") == [HOST, instance["endpoint"]["port"]]
                     and all(item["evidence_ref_verified"] for item in collectors.values()))
    window = comparison_window(records, [row[1] for row in rows])
    replay_ok = execution["exit_code"] == 0 and report.get("synthetic") is synthetic and report.get("rule_id") == RULE
    passed = (not synthetic and not errors and same_instance and same_endpoint and window["passed"]
              and replay_ok and (report.get("outcome"), report.get("reason_code")) == (outcome, reason)
              and len(evidence) == 2 and not excluded
              and all(item["status"] == "success" and item["expected_polarity_verified"] for item in collectors.values()))
    summary = {
        "batch_id": directory.name, "debug_enabled": debug, "synthetic": synthetic, "fault_test": fault,
        "endpoint": instance["endpoint"], "same_instance": same_instance, "same_endpoint": same_endpoint,
        "comparison_window": window, "collectors": collectors, "errors": errors,
        "expected": {"outcome": outcome, "reason_code": reason},
        "replay": {"exit_code": execution["exit_code"], "outcome": report.get("outcome"),
                   "reason_code": report.get("reason_code"), "excluded_evidence": excluded},
        "passed": passed, "acceptance_exit_code": 0 if passed else 1,
    }
    if synthetic:
        failed = collectors[fault]
        other = collectors["http" if fault == "nuclei" else "nuclei"]
        fault_detail = ("timed out after 2 s" if fault == "nuclei" else "RuntimeError: " + HTTP_THROW)
        fault_status = "timeout" if fault == "nuclei" else "failed"
        if fault == "nuclei":
            files = [directory / name for name in ("nuclei.stdout", "nuclei.stderr")]
            raw_preserved = all(path.is_file() and path.read_bytes() == NUCLEI_STUB for path in files)
        else:
            files = [directory / name for name in ("http.headers", "http.body")]
            raw_preserved = all(path.is_file() and path.stat().st_size > 0 for path in files)
        expected_exclusion = fault + "_execution_incomplete"
        checks = {
            "failed_reason_archived": failed["failure_reason"] == fault_detail and failed["status"] == fault_status,
            "failed_source_raw_preserved": raw_preserved and failed["raw_ref_verified"],
            "other_source_archived_and_admitted": (other["status"] == "success" and other["evidence_ref_verified"]
                                                   and other["expected_polarity_verified"]),
            "failed_source_excluded": (replay_ok and failed["excluded_ref_verified"] and len(excluded) == 1
                                       and excluded[0]["reason_code"] == expected_exclusion and len(evidence) == 1
                                       and (report["outcome"], report["reason_code"])
                                       == ("INSUFFICIENT_EVIDENCE", "evidence_excluded")),
            "acceptance_failed": not passed,
        }
        summary["fault_regression"] = {"passed": not errors and same_instance and all(checks.values()), "checks": checks}
    summary_path = directory / "summary.json"
    save_json(summary_path, summary)
    print("{} {} / {}: {}".format("PASS" if passed else "FAIL", report.get("outcome"),
                                  report.get("reason_code"), summary_path), flush=True)
    if synthetic:
        print("Fault regression ({}): {} (acceptance exit 1 expected)".format(
            fault, "PASS" if summary["fault_regression"]["passed"] else "FAIL"), flush=True)
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fault-test", choices=SOURCES, help="run one labeled fault regression; acceptance exits 1")
    options = parser.parse_args()
    tool_names = {"go": "go", "nuclei": "nuclei", "http": "curl.exe", "netstat": "netstat.exe"}
    tools = {key: shutil.which(name) for key, name in tool_names.items()}
    missing = [tool_names[key] for key in ("go", "netstat") if tools[key] is None]
    if missing:
        parser.error("required on PATH: " + ", ".join(missing))
    for source in SOURCES:
        # The collector records a launch failure and lets the other source proceed.
        tools[source] = tools[source] or tool_names[source]

    parent = ROOT / ".runtime" / "acceptance" / "p3"
    parent.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="test-" if options.fault_test else "run-", dir=str(parent)))
    print("P3 evidence: {}".format(run), flush=True)
    env = os.environ.copy()
    env["GOCACHE"] = str(ROOT / ".cache" / "go-build")
    Path(env["GOCACHE"]).mkdir(parents=True, exist_ok=True)
    binaries = {name: run / (name + ".exe") for name in ("demo", "verax-replay")}
    for name, binary in binaries.items():
        build = {}
        capture(build, [tools["go"], "build", "-o", str(binary), "./cmd/" + name],
                run / (name + ".build.stdout"), run / (name + ".build.stderr"), 120, env)
        save_json(run / (name + ".build.json"), build)
        if build["execution_status"] != "success":
            print("Build failed for {}: {}; see {}".format(name, build["failure_reason"], run), file=sys.stderr)
            return 1

    results = []
    for debug in ((False,) if options.fault_test else (True, False)):
        prefix = ("test-{}-".format(options.fault_test) if options.fault_test else "") + "debug-{}-".format(
            "on" if debug else "off")
        directory = Path(tempfile.mkdtemp(prefix=prefix, dir=str(run)))
        results.append(run_batch(directory, binaries, tools, debug, options.fault_test))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
