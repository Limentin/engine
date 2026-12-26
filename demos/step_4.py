"""Step 4: rules, limits, protection of the backends, and logs.

Usage: python3 demos/step_4.py

A small shop with rules. First somebody asks what would happen to a request. Then one client asks
too often, a redirect is added while the gateway runs, and a backend gets more work than it can do.
At the end the access log and the metrics have to agree with what the clients counted.
"""

from __future__ import annotations

import collections
import http.client
import http.server
import json
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
SHOP, BACKEND, METRICS = 18473, 18474, 18475

CONFIG = f"""
trusted_proxies = ["127.0.0.1"]

[[tables]]
name = "moved"
by = "${{path}}"
entries = {{ "/team" = "/about/people" }}

[[limiters]]
name = "per-client"
by = "${{client}}"
requests = 5
burst = 20

[[virtual_servers]]
name = "shop"
listen = "127.0.0.1:{SHOP}"
rules = [
  {{ when = "table.moved", redirect = {{ to = "${{table.moved}}", status = 301 }} }},
  {{ when = "path ~ '^/item/([0-9]+)$'", rewrite = "/product?id=${{1}}" }},
  {{ when = "path starts_with '/search'", limit = "per-client" }},
]
routes = [
  {{ path = "/", pool = "plain" }},
  {{ path = "/protected", pool = "protected" }},
  {{ path = "/broken", pool = "failing" }},
]

[[pools]]
name = "plain"
servers = ["127.0.0.1:{BACKEND}"]

[[pools]]
name = "protected"
servers = ["127.0.0.1:{BACKEND}"]
adaptive = {{ min = 1, max = 100 }}

[[pools]]
name = "failing"
servers = ["127.0.0.1:{BACKEND}"]
failing = {{ percent = 50, seconds = 10, requests = 20 }}
passive = {{ failures = 0 }}

[[access_logs]]
file = "{{folder}}/access.log"
fields = {{ path = "${{sent_path}}", status = "${{status}}", ms = "${{duration_ms}}" }}

[metrics]
listen = "127.0.0.1:{METRICS}"

[admin]
socket = "{{folder}}/api"
"""


class Backend(http.server.BaseHTTPRequestHandler):
    """Four requests at the same time, 10 ms each. More of them wait."""

    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    places = threading.Semaphore(4)
    seen: collections.Counter[str] = collections.Counter()

    def do_GET(self) -> None:
        Backend.seen[self.path.split("/")[1]] += 1
        slow = self.path.startswith(("/busy", "/protected"))
        if slow:
            with Backend.places:
                time.sleep(0.01)
        body = self.path.encode()
        self.send_response(500 if self.path.startswith("/broken") else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        pass


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 256


statuses: collections.Counter[str] = collections.Counter()
lock = threading.Lock()


def ask(connection: http.client.HTTPConnection, path: str, client: str) -> tuple[int, str]:
    connection.request("GET", path, headers={"X-Forwarded-For": client})
    answer = connection.getresponse()
    text = answer.read().decode()
    with lock:
        statuses[f"{answer.status // 100}xx"] += 1
    return answer.status, answer.headers.get("Location") or text


def one(path: str, client: str = "10.0.0.1") -> tuple[int, str]:
    connection = http.client.HTTPConnection("127.0.0.1", SHOP, timeout=10)
    try:
        return ask(connection, path, client)
    finally:
        connection.close()


def crowd(path: str, clients: int, seconds: float) -> tuple[collections.Counter[int], float]:
    """Many clients that ask again and again. Returns what they got, and the middle time of a
    good answer in ms."""
    end = time.monotonic() + seconds
    got: collections.Counter[int] = collections.Counter()
    times: list[float] = []

    def work(number: int) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", SHOP, timeout=10)
        while (start := time.monotonic()) < end:
            status, _ = ask(connection, path, f"10.1.0.{number}")
            with lock:
                got[status] += 1
                if status == 200:
                    times.append((time.monotonic() - start) * 1000)
            if status != 200:
                time.sleep(0.02)
        connection.close()

    threads = [threading.Thread(target=work, args=(number,)) for number in range(clients)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return got, statistics.median(times) if times else 0.0


def tell(folder: Path, command: str, *words: str) -> str:
    call = [PROGRAM, command, folder / "api", *words]
    return subprocess.run(call, capture_output=True, text=True, check=True).stdout


def metrics() -> str:
    connection = http.client.HTTPConnection("127.0.0.1", METRICS, timeout=10)
    connection.request("GET", "/metrics")
    return connection.getresponse().read().decode()


def demo(folder: Path) -> list[bool]:
    good = []

    def check(text: str, is_right: bool) -> None:
        good.append(is_right)
        print(f"{'ok   ' if is_right else 'WRONG'} {text}")

    print("What would happen to /item/42?\n")
    print(tell(folder, "explain", "http://shop.test/item/42"))
    check("and that is what the backend gets", one("/item/42") == (200, "/product?id=42"))

    start = time.monotonic()
    burst = collections.Counter(one("/search")[0] for _ in range(60))
    # Five of the first second and 20 more at once, then 5 a second.
    most = 25 + (time.monotonic() - start) * 5
    check(f"one client asks 60 times in a row: {dict(burst)}", 25 <= burst[200] <= most)
    check("another client doesn't notice", one("/search", "10.0.0.2")[0] == 200)

    check("/jobs is an ordinary page", one("/jobs") == (200, "/jobs"))
    tell(folder, "table", "moved", "/jobs", "https://jobs.example.com/")
    check("a moment later it leads somewhere else", one("/jobs") == (301, "https://jobs.example.com/"))

    print("\nA backend that can do 4 requests at a time gets 64 clients:")
    plain, plain_ms = crowd("/busy", 64, 4)
    print(f"      without protection: {plain[200]} answers, {plain_ms:.0f} ms each")
    guarded, guarded_ms = crowd("/protected", 64, 4)
    print(f"      with `adaptive`: {guarded[200]} answers, {guarded_ms:.0f} ms each, the rest refused at once")
    check("answers are at least twice as fast, for at least half of the work",
          guarded_ms * 2 < plain_ms and guarded[200] * 2 > plain[200])

    broken, _ = crowd("/broken", 16, 2)
    reached = Backend.seen["broken"]
    check(f"a backend that only fails is left alone: {reached} of {broken.total()} requests reached it",
          reached * 2 < broken.total())

    page = metrics()
    total = statuses.total()
    for _ in range(50):
        lines = [json.loads(line) for line in (folder / "access.log").read_text().splitlines()]
        if len(lines) >= total:
            break
        time.sleep(0.1)
    logged = collections.Counter(f"{line['status'] // 100}xx" for line in lines)
    check(f"the log has every request: {dict(sorted(logged.items()))}", logged == statuses)
    named = [f'limentin_answers_total{{virtual_server="shop",status="{status}"}} {count}\n'
             for status, count in statuses.items()]
    check("and the metrics have the same numbers", all(line in page for line in named))
    return good


def main() -> int:
    ports = [str(port) for port in (SHOP, BACKEND, METRICS)]
    if subprocess.run([sys.executable, ENGINE / "demos/check_ports.py", *ports]).returncode:
        return 1
    subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=ENGINE, check=True)
    server = Server(("127.0.0.1", BACKEND), Backend)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        config = folder / "gateway.toml"
        config.write_text(CONFIG.replace("{folder}", name))
        gateway = subprocess.Popen([PROGRAM, "run", config], stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if (folder / "api").exists():
                    break
                time.sleep(0.05)
            good = demo(folder)
        finally:
            gateway.terminate()
            gateway.wait(40)
    print("\nPassed." if all(good) else "\nNot passed.")
    return 0 if all(good) else 1


if __name__ == "__main__":
    sys.exit(main())
