"""Check the read-only P6 Web pages against P6 CLI status results over HTTP."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
from html.parser import HTMLParser
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlencode, urlsplit


class ReviewPage(HTMLParser):
    def __init__(self, raw):
        super().__init__()
        self.rows = []
        self.facts = {}
        self.status = None
        self.text = []
        self.row = None
        self.term = None
        self.capture = None
        self.feed(raw.decode("utf-8"))
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "tr":
            self.row = {}
        elif tag == "td" and self.row is not None and attrs.get("data-label") != "时间":
            self.capture = (tag, attrs["data-label"], [])
        elif tag == "a" and self.capture and self.capture[1] == "复核 ID":
            self.row["href"] = attrs.get("href")
        elif tag in ("dt", "dd") and self.row is None:
            self.capture = (tag, None, [])
        elif tag == "span" and self.row is None and "status" in attrs.get("class", "").split():
            self.capture = (tag, None, [])

    def handle_data(self, data):
        if self.capture:
            self.capture[2].append(data)
        self.text.append(data)

    def handle_endtag(self, tag):
        if tag == "tr":
            if self.row:
                self.rows.append(self.row)
            self.row = None
        if self.capture is None or self.capture[0] != tag:
            return
        _, label, parts = self.capture
        value = "".join(parts).strip()
        self.capture = None
        if tag == "td":
            self.row[label] = value
        elif tag == "dt":
            self.term = value
        elif tag == "dd":
            self.facts[self.term] = value
        elif tag == "span":
            self.status = value


def check(actual, expected, label):
    if actual != expected:
        raise RuntimeError(f"{label}: expected {expected!r}, got {actual!r}")


def request(port, path, expected_status=200, method="GET"):
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request(method, path)
        response = connection.getresponse()
        check(response.status, expected_status, f"{method} {path} HTTP status")
        check(response.getheader("Cache-Control"), "no-store", f"{method} {path} caching")
        if path == "/styles.css":
            check(response.getheader("Content-Type"), "text/css; charset=utf-8", f"GET {path} content type")
        return response.read()
    finally:
        connection.close()


def wait_for_history(port):
    deadline = time.monotonic() + 10
    while True:
        try:
            return request(port, "/")
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


def verify_detail(port, row, review):
    review_id = review["task_id"]
    target = "/review?" + urlencode({"id": review_id})
    check(row.get("href"), target, f"{review_id} history link")
    check(row.get("源 P5 任务 ID"), review["source_task_id"], f"{review_id} history source ID")
    check(row.get("任务状态"), review["status"], f"{review_id} history status")

    raw = request(port, target)
    page = ReviewPage(raw)
    check(review_id in page.text, True, f"{review_id} detail ID")
    check(page.status, review["status"], f"{review_id} detail status")
    result = review["result"]
    decision = result["decision"]
    facts = {
        "源 P5 任务 ID": review["source_task_id"],
        "已保存的历史裁决": result["stored_outcome"],
        "重判裁决": decision["outcome"],
        "重判理由": decision["reason"],
    }
    if decision.get("reason_code"):
        facts["理由代码"] = decision["reason_code"]
    for label, expected in facts.items():
        check(page.facts.get(label), expected, f"{review_id} detail {label}")
    match = "true" if result["matches_stored"] else "false"
    check(f"matches_stored = {match}" in page.text, True, f"{review_id} detail matches_stored")

    evidence = [
        {
            "证据 ID": ref["evidence_id"],
            "文件名": ref["path"].replace("\\", "/").rsplit("/", 1)[-1],
            "SHA-256": ref["sha256"],
            "JSON Pointer": ref["pointer"],
        }
        for ref in result["verified_originals"]
    ]
    check(page.rows, evidence, f"{review_id} detail evidence")
    check(review["source_database"] in "".join(page.text), False, f"{review_id} displayed private DB path")
    return {
        "path": target,
        "http_status": 200,
        "body_sha256": sha256(raw).hexdigest(),
        "task_id": review_id,
        "source_task_id": review["source_task_id"],
        "status": review["status"],
        "stored_outcome": result["stored_outcome"],
        "outcome": decision["outcome"],
        "matches_stored": result["matches_stored"],
        "evidence_refs": len(evidence),
    }


def verify_web(port, reviews):
    raw = wait_for_history(port)
    page = ReviewPage(raw)
    rows = {row["复核 ID"]: row for row in page.rows}
    check(sorted(rows), sorted(review["task_id"] for review in reviews), "review history IDs")
    check(len(page.rows), len(reviews), "review history row count")
    details = [verify_detail(port, rows[review["task_id"]], review) for review in reviews]
    check(bool(request(port, "/styles.css")), True, "stylesheet response has bytes")
    request(port, "/", expected_status=405, method="POST")
    return {
        "history": {"path": "/", "http_status": 200, "rows": len(rows), "body_sha256": sha256(raw).hexdigest()},
        "details": details,
        "styles_status": 200,
        "post_status": 405,
    }


def port_from_url(url):
    parsed = urlsplit(url)
    if (parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port
            or parsed.username is not None or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("--url must be http://127.0.0.1:<port>")
    return parsed.port


@contextmanager
def start_web(web, review_db):
    with TemporaryDirectory(prefix="verax-p7-web-") as temp:
        log = Path(temp) / "web.log"
        with log.open("wb") as stderr:
            args = [str(web.resolve()), "-review-db", str(review_db.resolve()), "-listen", "127.0.0.1:0"]
            process = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=stderr)
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and process.poll() is None:
                    match = re.search(r"P6 review history http://127\.0\.0\.1:(\d+)/", log.read_text(encoding="utf-8"))
                    if match:
                        yield int(match[1])
                        return
                    time.sleep(0.05)
                raise RuntimeError("Web startup failed: " + log.read_text(encoding="utf-8").strip())
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reviews", required=True, type=Path)
    parser.add_argument("--review-db", required=True, type=Path)
    server = parser.add_mutually_exclusive_group(required=True)
    server.add_argument("--web", type=Path, help="start this host Web executable on an ephemeral loopback port")
    server.add_argument("--url", help="verify an existing loopback Web endpoint, e.g. a published Docker port")
    args = parser.parse_args()

    try:
        reviews = json.loads(args.reviews.read_text(encoding="utf-8"))
        check(len(reviews), 6, "P7 CLI review count")
        before = sha256(args.review_db.read_bytes()).hexdigest()
        if args.web:
            with start_web(args.web, args.review_db) as port:
                report = verify_web(port, reviews)
        else:
            report = verify_web(port_from_url(args.url), reviews)
        after = sha256(args.review_db.read_bytes()).hexdigest()
        check(after, before, "queue SHA-256 after Web queries")
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        parser.exit(1, f"P7 Web verification failed: {error}\n")
    report["queue_sha256_before"] = before
    report["queue_sha256_after"] = after
    report["accepted"] = True
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
