"""Run the two shipped rules against the loopback demo using the Python 3 standard library."""

import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing, contextmanager


ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
PORT_RULE = "web-tcp-3306-closed"
PAGE_RULE = "web-debug-not-exposed"
TEMPLATE = "veraxcore-debug-exposure"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def save_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def port_is_open():
    try:
        with socket.create_connection((HOST, 3306), timeout=3):
            return True
    except ConnectionRefusedError:
        return False


def read_http(port, path):
    with closing(http.client.HTTPConnection(HOST, port, timeout=1)) as conn:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status, response.read()


@contextmanager
def local_demo(executable, directory, debug, expose_port):
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
    args = [str(executable), "-listen", f"{HOST}:{port}"]
    if debug:
        args.append("-debug")
    if expose_port:
        args += ["-expose-port", "3306"]
    label = "on" if debug else "off"
    log_path = directory / f"demo-{label}.log"
    save_json(directory / f"demo-{label}-args.json", args)
    with log_path.open("wb") as log:
        child = subprocess.Popen(args, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                require(child.poll() is None, f"demo exited early; see {log_path}")
                try:
                    if read_http(port, "/") == (200, b"VeraxCore local demo service\n"):
                        break
                except OSError:
                    pass
                time.sleep(0.05)
            else:
                raise RuntimeError(f"demo did not become ready; see {log_path}")
            status, body = read_http(port, "/debug")
            require(status == (200 if debug else 404) and
                    (b"VERAXCORE_DEMO_DEBUG_ENABLED" in body) == debug,
                    "unexpected demo response before verification")
            yield f"http://{HOST}:{port}"
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def verify_case(binaries, directory, db_path, url, scenario, open_port):
    args = [str(binaries["veraxcore"]), "-target", url, "-asset-type", "web",
            "-rules", "configs/rules.json", "-db", str(db_path),
            "-runtime-dir", str(directory / "nuclei"), "-json"]
    result = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=110)
    save_json(directory / f"{scenario}-command.json", {"argv": args, "exit": result.returncode})
    (directory / f"{scenario}.json").write_bytes(result.stdout)
    (directory / f"{scenario}.stderr").write_bytes(result.stderr)
    require(result.returncode in (0, 2, 3), f"{scenario}: CLI failed; see {directory}")
    report = json.loads(result.stdout)
    require(report["target"]["url"] == url, "unexpected report target")
    facts = report["nmap"]["ports"]
    require(report["nmap"]["execution"]["status"] == "success" and len(facts) == 1 and
            (facts[0]["host"], facts[0]["protocol"], facts[0]["port"]) == (HOST, "tcp", 3306),
            f"{scenario}: missing Nmap evidence for TCP 3306")
    state = facts[0]["state"]
    require(state in ({"open"} if open_port else {"closed", "filtered"}),
            f"{scenario}: Nmap state {state!r} disagrees with independent socket observation")
    port_verdict = {"open": "non_compliant", "closed": "compliant", "filtered": "unknown"}[state]
    expected_page = {"debug-off": "compliant", "debug-on": "non_compliant", "unreachable": "unknown"}[scenario]
    checks = {c["rule_id"]: c["verdict"] for c in report["checks"]}
    require(checks == {PORT_RULE: port_verdict, PAGE_RULE: expected_page}, f"{scenario}: {checks}")
    failed = scenario == "unreachable"
    require(report["status"] == ("partial" if failed else "completed"), "incorrect task status")
    execution = report["nuclei"]["execution"]
    require(execution["status"] == ("failed" if failed else "success"), "incorrect Nuclei status")
    if failed:
        require(execution.get("error"), "unreachable target has no recorded tool error")
    hits = [(f["template_id"], f["matched_at"]) for f in report["nuclei"]["findings"]]
    require(hits == ([(TEMPLATE, url + "/debug")] if scenario == "debug-on" else []),
            f"{scenario}: incorrect finding evidence")
    expected_exit = 0
    if "unknown" in checks.values():
        expected_exit = 3
    elif "non_compliant" in checks.values():
        expected_exit = 2
    require(result.returncode == expected_exit, f"{scenario}: exit {result.returncode}, expected {expected_exit}")
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
        run_id = (report["id"],)
        require(db.execute("SELECT status,target_url FROM runs WHERE id=?", run_id).fetchone()
                == (report["status"], url), "database task differs from CLI")
        require(dict(db.execute("SELECT rule_id,verdict FROM check_results WHERE run_id=?", run_id))
                == checks, "database verdicts differ from CLI")
        require(db.execute("SELECT host,port,state FROM port_facts WHERE run_id=?", run_id).fetchall()
                == [(HOST, 3306, state)], "database port evidence differs from CLI")
        require(db.execute("SELECT template_id,matched_at FROM findings WHERE run_id=?", run_id).fetchall()
                == hits, "database findings differ from CLI")
        tool_rows = db.execute("SELECT tool,status,exit_code,stdout,stderr FROM tool_runs WHERE run_id=? ORDER BY tool", run_id)
        expected_tools = [tuple(report[tool]["execution"][key] for key in ("tool", "status", "exit_code", "stdout", "stderr"))
                          for tool in ("nmap", "nuclei")]
        require(tool_rows.fetchall() == expected_tools, "database tool evidence differs from CLI")
    return {"scenario": scenario, "run_id": report["id"], "url": url, "tcp_3306": state,
            "checks": checks, "cli_exit": result.returncode, "db_verified": True}


def main():
    for name in ("go", "nmap", "nuclei"):
        require(shutil.which(name), f"{name} is required on PATH")
    parent = ROOT / ".runtime" / "acceptance"
    parent.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="run-", dir=parent))
    print(f"Evidence: {directory}", flush=True)
    binaries = {}
    for name in ("demo", "veraxcore"):
        binaries[name] = directory / (name + (".exe" if os.name == "nt" else ""))
        subprocess.run(["go", "build", "-o", str(binaries[name]), "./cmd/" + name], cwd=ROOT, check=True)
    inputs = ["configs/rules.json", "templates/demo-debug.yaml"]
    save_json(directory / "input-hashes.json",
              {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in inputs})
    db_path = directory / "verification.db"
    cases = []
    for debug in (False, True):
        expose = debug and not port_is_open()
        with local_demo(binaries["demo"], directory, debug, expose) as url:
            open_port = port_is_open()
            require(not debug or open_port, "the debug-on fixture requires an open TCP 3306")
            case = verify_case(binaries, directory, db_path, url, "debug-on" if debug else "debug-off", open_port)
            cases.append(case)
    # The last demo has stopped. Use its URL again to test unreliable negative evidence.
    cases.append(verify_case(binaries, directory, db_path, url, "unreachable", port_is_open()))
    save_json(directory / "summary.json", cases)
    for case in cases:
        print(case["scenario"], case["tcp_3306"], case["checks"], "exit", case["cli_exit"])


if __name__ == "__main__":
    main()
