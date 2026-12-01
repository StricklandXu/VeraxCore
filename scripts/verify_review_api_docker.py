"""Verify the Docker review API and read-only Web against the six archived P5 cases."""

import argparse
from contextlib import contextmanager
import csv
from hashlib import sha256
from http.client import HTTPConnection
import io
import json
from pathlib import Path, PurePosixPath
from stat import S_IMODE
import subprocess
import sys
import time
from uuid import uuid4

from verify_p7_web import check, verify_web


ROOT = Path(__file__).resolve().parents[1]
WORK = PurePosixPath("/work")
MANIFEST = "testdata/p7/acceptance.json"
COLLECTION = "/api/reviews"
ARCHIVES = {
    ".runtime/acceptance/p5/p5.sqlite": "docs/verification/p5/evidence",
    ".runtime/acceptance/p5-replay-verification/run-0iubfvlc/new.sqlite":
        ".runtime/acceptance/p5-replay-verification/run-0iubfvlc/originals",
}


def docker(*args, timeout=60, check_exit=True):
    result = subprocess.run(
        ["docker", *args], capture_output=True, encoding="utf-8", timeout=timeout
    )
    if check_exit:
        require_success(result, *args)
    return result


def require_success(result, *args):
    if result.returncode:
        raise RuntimeError(f"docker {args[0]} exited with {result.returncode}: {result.stderr.strip()}")


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def bind(source, destination, readonly):
    return source.absolute(), str(destination), readonly


def mount_flags(mounts):
    flags = []
    for source, destination, readonly in mounts:
        fields = ["type=bind", f"source={source}", f"target={destination}"]
        if readonly:
            fields.append("readonly")
        csv_value = io.StringIO()
        csv.writer(csv_value).writerow(fields)
        flags.extend(("--mount", csv_value.getvalue().rstrip("\r\n")))
    return flags


def digest(path):
    with path.open("rb") as stream:
        result = sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
        return result.hexdigest()


def archive_hashes(groups):
    paths = set()
    for database, cases in groups.items():
        paths.add(ROOT / database)
        for case in cases:
            folder = ROOT / ARCHIVES[database] / case["task_id"]
            paths.update(entry for entry in folder.iterdir() if entry.is_file())
    check(len(paths), 22, "two P5 databases and 20 archive files")
    relative_paths = sorted(path.relative_to(ROOT).as_posix() for path in paths)
    return [{"path": path, "sha256": digest(ROOT / path)} for path in relative_paths]


def archive_mounts(database, cases):
    paths = [database] + [
        f"{ARCHIVES[database]}/{case['task_id']}" for case in cases
    ]
    return [bind(ROOT / path, WORK / path, True) for path in paths]


def write_linux_permissions(report, paths):
    if sys.platform != "linux":
        return
    entries = []
    for path in sorted(set(paths)):
        metadata = path.stat()
        entries.append({
            "path": str(path), "uid": metadata.st_uid, "gid": metadata.st_gid,
            "mode": f"{S_IMODE(metadata.st_mode):04o}",
        })
    write_json(report, entries)


@contextmanager
def service(output, label, image, user_flags, mounts, command, port):
    name = f"veraxcore-{label}-{uuid4().hex}"
    identifier = docker(
        "create", "--name", name, "--publish", f"127.0.0.1::{port}",
        *user_flags, *mount_flags(mounts), image, *command
    ).stdout.strip()
    try:
        docker("start", identifier)
        details = json.loads(docker("inspect", identifier).stdout)[0]
        write_json(output / f"{label}-inspect.json", details)
        check(details["Image"], image, f"{label} image")
        check(details["State"]["Running"], True, f"{label} running")
        expected = {destination: not readonly for _, destination, readonly in mounts}
        actual = {entry["Destination"]: entry["RW"] for entry in details["Mounts"] if entry["Type"] == "bind"}
        check(len(details["Mounts"]), len(expected), f"{label} mount count")
        check(actual, expected, f"{label} mounted permissions")
        sources = {entry["Destination"]: entry["Source"] for entry in details["Mounts"]}
        if sys.platform == "linux":
            check(
                {target: Path(source).resolve() for target, source in sources.items()},
                {target: source.resolve() for source, target, _ in mounts},
                f"{label} bind sources",
            )
        published = {name: bindings for name, bindings in details["NetworkSettings"]["Ports"].items() if bindings}
        check(list(published), [f"{port}/tcp"], f"{label} published port")
        bindings = published[f"{port}/tcp"]
        check([entry["HostIp"] for entry in bindings], ["127.0.0.1"], f"{label} published address")
        status = docker("exec", identifier, "cat", "/proc/1/status").stdout
        identity = {
            line.split(":", 1)[0].lower(): int(line.split()[2])
            for line in status.splitlines() if line.startswith(("Uid:", "Gid:"))
        }
        check(sorted(identity), ["gid", "uid"], f"{label} process identity")
        write_json(output / f"{label}-identity.json", identity)
        yield int(bindings[0]["HostPort"]), sources
    finally:
        try:
            stopped = docker("stop", "--time", "20", identifier, check_exit=False)
            logs = docker("logs", identifier, check_exit=False)
            (output / f"{label}.log").write_text(logs.stdout + logs.stderr, encoding="utf-8")
            require_success(stopped, "stop")
            require_success(logs, "logs")
        finally:
            docker("rm", "-f", identifier)


def api_request(port, method, path, status, payload=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        if payload is None:
            connection.request(method, path)
        else:
            connection.request(method, path, json.dumps(payload), {"Content-Type": "application/json"})
        response = connection.getresponse()
        body = response.read().decode("utf-8")
        check(response.status, status, f"{method} {path} HTTP status ({body})")
        check(response.getheader("Cache-Control"), "no-store", f"{method} {path} caching")
        media_type = response.getheader("Content-Type", "").split(";", 1)[0]
        check(media_type, "application/json", f"{method} {path} content type")
        return json.loads(body), response.getheader("Location")
    finally:
        connection.close()


def wait_for_api(port):
    deadline = time.monotonic() + 15
    while True:
        try:
            api_request(port, "GET", COLLECTION, 405)
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


def submit(port, case):
    task = case["task_id"]
    accepted, location = api_request(port, "POST", COLLECTION, 202, {"source_task_id": task})
    expected = f"{COLLECTION}/{accepted['task_id']}"
    check(accepted["status"], "queued", f"{task} submit status")
    check(accepted["status_url"], expected, f"{task} status_url")
    check(location, expected, f"{task} Location")
    return {"http_status": 202, "location": location, "body": accepted}


def completed(port, submission):
    path = submission["location"]
    deadline = time.monotonic() + 15
    while True:
        state, _ = api_request(port, "GET", path, 200)
        if state["status"] == "completed":
            return state
        if state["status"] not in ("queued", "running") or time.monotonic() >= deadline:
            raise RuntimeError(f"review {path} did not complete: {state}")
        time.sleep(0.05)


def public_replay(value, key=None):
    if isinstance(value, dict):
        return {name: public_replay(member, name) for name, member in value.items()}
    if isinstance(value, list):
        return [public_replay(member, key) for member in value]
    if key == "path" and isinstance(value, str):
        return value.replace("\\", "/").rsplit("/", 1)[-1]
    return value


def verify_case(image, user_flags, mounts, case, submission, status):
    task, outcome = case["task_id"], case["outcome"]
    source = str(WORK / case["database"])
    cli = json.loads(docker(
        "run", "--rm", "--network", "none", *user_flags, *mount_flags(mounts), image,
        "verax-threat-run", "-mode", "replay", "-db", source, "-task", task
    ).stdout)
    check(status["task_id"], submission["body"]["task_id"], f"{task} review ID")
    check(status["source_task_id"], task, f"{task} source ID")
    check("source_database" in status, False, f"{task} private database path field")
    check(all(status.get(key) for key in ("queued_at", "started_at", "finished_at")), True, f"{task} timestamps")
    check(status["result"], public_replay(cli), f"{task} full HTTP result versus image CLI replay")
    check(status["result"]["stored_outcome"], outcome, f"{task} stored outcome")
    check(status["result"]["decision"]["outcome"], outcome, f"{task} recomputed outcome")
    check(status["result"]["matches_stored"], True, f"{task} matches stored outcome")
    return {"case": case, "submit": submission, "query_http_status": 200, "review": status, "cli_replay": cli}


def verify_services(output, image, user_flags, groups):
    queue = output / "queue"
    queue.mkdir()
    queue_file = queue / "review.sqlite"
    queue_mount = WORK / "queue"
    queue_path = str(queue_mount / queue_file.name)
    write_linux_permissions(output / "queue-permissions-before.json", [queue])
    queue_source = None
    verified = []
    for index, (database, cases) in enumerate(groups.items(), 1):
        readonly = archive_mounts(database, cases)
        mounts = readonly + [bind(queue, queue_mount, False)]
        command = (
            "verax-threat-review-api", "-container-listen", "-listen", "0.0.0.0:8767",
            "-db", str(WORK / database), "-review-db", queue_path,
        )
        with service(output, f"api-{index}", image, user_flags, mounts, command, 8767) as (port, sources):
            wait_for_api(port)
            if queue_source is None:
                queue_source = sources[str(queue_mount)]
                check(queue_file.is_file(), True, "API created the SQLite queue in the host bind directory")
                write_linux_permissions(output / "queue-permissions-after.json", [queue, queue_file])
            check(sources[str(queue_mount)], queue_source, f"API {index} queue bind source")
            submissions = [(case, submit(port, case)) for case in cases]
            for case, submission in submissions:
                result = completed(port, submission)
                verified.append(verify_case(image, user_flags, readonly, case, submission, result))
                write_json(output / "api.json", verified)
            if index == len(groups):
                # Compare the same six persisted records through both live services.
                before = digest(queue_file)
                web_cmd = (
                    "verax-threat-review-web", "-container-listen", "-listen", "0.0.0.0:8766",
                    "-review-db", queue_path,
                )
                web_mounts = [bind(queue, queue_mount, True)]
                with service(output, "web", image, user_flags, web_mounts, web_cmd, 8766) as (web_port, sources):
                    check(sources[str(queue_mount)], queue_source, "Web and API queue bind source")
                    reviews = []
                    for entry in verified:
                        state, _ = api_request(port, "GET", entry["submit"]["location"], 200)
                        check(state, entry["review"], f"{state['task_id']} API status with Web running")
                        reviews.append(dict(state, source_database=str(WORK / entry["case"]["database"])))
                    web = verify_web(web_port, reviews)
                after = digest(queue_file)
                check(after, before, "P6 queue SHA-256 before and after Web")
                write_json(output / "web.json", dict(web, queue_sha256_before=before, queue_sha256_after=after))
    return verified, web


def verify_p7(output, image, user_flags, groups, archive_before):
    mounts = [bind(ROOT / MANIFEST, WORK / MANIFEST, True)]
    for database, cases in groups.items():
        mounts.extend(archive_mounts(database, cases))
    result = docker(
        "run", "--rm", "--network", "none", *user_flags, *mount_flags(mounts), image,
        "verax-p7-compare", "-manifest", MANIFEST, "-repeat", "10", timeout=120, check_exit=False,
    )
    (output / "p7.json").write_text(result.stdout, encoding="utf-8")
    (output / "p7.log").write_text(result.stderr, encoding="utf-8")
    require_success(result, "run")
    p7 = json.loads(result.stdout)
    check(p7["accepted"] and p7["input_integrity"], True, "P7 acceptance and input integrity")
    check(p7["summary"]["matched"], 60, "P7 matched comparisons")
    check(p7["summary"]["comparisons"], 60, "P7 total comparisons")
    check(p7["sha256_before"], archive_before, "P7 original input hashes")
    check(p7["sha256_after"], archive_before, "P7 final input hashes")
    return p7


def verify(output, image_name, user_flags):
    cases = json.loads((ROOT / MANIFEST).read_text(encoding="utf-8"))["cases"]
    groups = {database: [case for case in cases if case["database"] == database] for database in ARCHIVES}
    check(len(cases), 6, "P5 cases")
    for database, samples in groups.items():
        check(len(samples), 3, f"{database} cases")
    image_details = json.loads(docker("image", "inspect", image_name).stdout)[0]
    image = image_details["Id"]
    write_json(output / "image-inspect.json", image_details)
    (output / "docker-version.txt").write_text(docker("version").stdout, encoding="utf-8")
    before = archive_hashes(groups)
    write_json(output / "sha256-before.json", before)
    archive_paths = [ROOT / entry["path"] for entry in before]
    archive_paths.extend(
        ROOT / ARCHIVES[database] / case["task_id"] for database, samples in groups.items() for case in samples
    )
    write_linux_permissions(output / "p5-permissions.json", archive_paths)
    try:
        reviews, web = verify_services(output, image, user_flags, groups)
        p7 = verify_p7(output, image, user_flags, groups, before)
    finally:
        after = archive_hashes(groups)
        write_json(output / "sha256-after.json", after)
        check(after, before, "P5 archives SHA-256 before and after Docker acceptance")
    outcomes = [entry["review"]["result"]["decision"]["outcome"] for entry in reviews]
    check(outcomes.count("INSUFFICIENT_EVIDENCE"), 2, "completed reviews with insufficient evidence")
    summary = {
        "accepted": True, "image": image, "go_version": p7["go_version"],
        "p5_files": len(before), "api_reviews": len(reviews),
        "completed_insufficient_evidence": outcomes.count("INSUFFICIENT_EVIDENCE"),
        "web_history_status": web["history"]["http_status"], "web_details": len(web["details"]),
        "web_post_status": web["post_status"],
        "web_evidence_references": sum(detail["evidence_refs"] for detail in web["details"]),
        "p7_matched": p7["summary"]["matched"], "p7_comparisons": p7["summary"]["comparisons"],
    }
    write_json(output / "summary.json", summary)
    print(json.dumps(summary, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="built Docker image tag or ID")
    parser.add_argument("--output", required=True, type=Path, help="new or empty output directory under .runtime")
    parser.add_argument("--user", help="optional container UID:GID for Linux bind-mount permissions")
    args = parser.parse_args()
    try:
        output = args.output.resolve()
        if (ROOT / ".runtime").resolve() not in output.parents:
            raise ValueError("--output must be a subdirectory of .runtime")
        output.mkdir(parents=True, exist_ok=True)
        if any(output.iterdir()):
            raise ValueError(f"--output must be empty: {output}")
        verify(output, args.image, ("--user", args.user) if args.user else ())
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Docker review acceptance failed: {error}\n")


if __name__ == "__main__":
    main()
