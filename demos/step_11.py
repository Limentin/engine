"""Step 11: a website from disk and from the cache, 1,000 clients who want the same expired page,
a backend that dies, purges, and a restart.

Usage: python3 demos/step_11.py
"""

from __future__ import annotations

import http.client
import os
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
WEB, BACKEND = 18473, 18474
CLIENTS = 1000
LARGE = bytes(range(256)) * 4096 * 20

CONFIG = """\
[admin]
socket = "{folder}/admin.sock"

[[caches]]
name = "pages"
largest_mb = 4
disk = {{ folder = "{folder}/cache", mb = 100 }}

[[virtual_servers]]
name = "web"
listen = "127.0.0.1:18473"
compression = {{ min_bytes = 1 }}
rules = [
  {{ cache = {{ in = "pages", stale_on_error_seconds = 60, parts_mb = 1, without_query = ["utm_*"] }} }},
  {{ answer_headers = {{ set = {{ X-Cache = "${{cache}}" }} }} }},
]
routes = [
  {{ path = "/", files = "{folder}/site", pool = "app" }},
  {{ path = "/downloads", strip_prefix = true, files = {{ folder = "{folder}/site", listing = true }} }},
]

[[pools]]
name = "app"
servers = ["127.0.0.1:18474"]
"""


class Server(ThreadingHTTPServer):
    request_queue_size = 2000
    daemon_threads = True


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = -1
    asked: Counter[str] = Counter()
    is_dead = False

    def do_GET(self) -> None:
        if Backend.is_dead:
            self.close_connection = True
            return
        name = self.path.split("?")[0]
        Backend.asked[name] += 1
        body, status = f"{name} {Backend.asked[name]}".encode(), 200
        if name == "/large.bin":
            body, wish = LARGE, self.headers["range"]
            if wish:
                first, _, last = wish.removeprefix("bytes=").partition("-")
                end = min(int(last) + 1, len(LARGE))
                body, status = LARGE[int(first) : end], 206
        # So that the others come while this one is on its way.
        time.sleep(0.2)
        self.send_response(status)
        if status == 206:
            self.send_header("content-range", f"bytes {first}-{end - 1}/{len(LARGE)}")
        # The second one lives longer, so that slow computers can serve everybody meanwhile.
        seconds = 1 if body in (b"/short 1", b"/soon 1") else 600
        self.send_header("cache-control", f"max-age={seconds}")
        self.send_header("etag", '"one"')
        self.send_header("cache-tag", "news" if "news" in name else "other")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        pass


def ask(path: str, **headers: str) -> tuple[int, dict[str, str], bytes]:
    client = http.client.HTTPConnection("127.0.0.1", WEB, timeout=30)
    client.request("GET", path, headers={key.replace("_", "-"): one for key, one in headers.items()})
    answer = client.getresponse()
    got = {key.lower(): value for key, value in answer.getheaders()}
    body = answer.read()
    client.close()
    return answer.status, got, body


def way(path: str) -> str:
    return ask(path)[1].get("x-cache", "")


class Demo:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.good = True
        site = folder / "site"
        (site / "docs").mkdir(parents=True)
        (site / "index.html").write_text("<h1>home</h1>")
        (site / "docs/guide.txt").write_text("0123456789")
        (site / ".env").write_text("secret")
        (folder / "secret").write_text("secret")
        (site / "way-out").symlink_to(folder / "secret")
        (folder / "limentin.toml").write_text(CONFIG.format(folder=folder))

    def say(self, what: str, got: object, wanted: object) -> None:
        fine = got == wanted
        self.good &= fine
        print(f"{'ok   ' if fine else 'WRONG'} {what}: {got}" + ("" if fine else f", not {wanted}"))

    def start(self) -> subprocess.Popen[bytes]:
        process = subprocess.Popen([PROGRAM, "run", self.folder / "limentin.toml"], stderr=subprocess.DEVNULL)
        for _ in range(200):
            time.sleep(0.05)
            try:
                ask("/")
                return process
            except OSError:
                pass
        sys.exit("the gateway doesn't start")

    def command(self, *words: str) -> str:
        command = [PROGRAM, words[0], self.folder / "admin.sock", *words[1:]]
        return subprocess.run(command, capture_output=True, text=True).stdout.strip()

    def files(self) -> None:
        status, headers, body = ask("/")
        self.say("the home page from disk", (status, body), (200, b"<h1>home</h1>"))
        self.say("again with its ETag", ask("/", if_none_match=headers["etag"])[0], 304)
        self.say("a part of a file", ask("/docs/guide.txt", range="bytes=2-4")[::2], (206, b"234"))
        self.say("a list of a folder", b"guide.txt" in ask("/downloads/docs/")[2], True)
        self.say("a hidden file", b"secret" in ask("/.env")[2], False)
        self.say("a link out of the folder", b"secret" in ask("/way-out")[2], False)
        self.say("a path out of the folder", b"secret" in ask("/docs/..%2f..%2fsecret")[2], False)

    def crowd(self) -> None:
        way("/short")
        time.sleep(1.2)
        before = Backend.asked["/short"]
        ways: Counter[str] = Counter()
        bodies: Counter[bytes] = Counter()
        gate = threading.Barrier(CLIENTS)

        def one() -> None:
            gate.wait()
            _, headers, body = ask("/short")
            ways[headers["x-cache"]] += 1
            bodies[body] += 1

        threads = [threading.Thread(target=one) for _ in range(CLIENTS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        print(f"      {CLIENTS} clients wanted a page that had expired: {dict(ways)}")
        self.say("requests to the backend", Backend.asked["/short"] - before, 1)
        self.say("clients with the new page", bodies, Counter({b"/short 2": CLIENTS}))

    def purges(self) -> None:
        for path in ["/news/1", "/news/2", "/about?utm_source=a"]:
            way(path)
        self.say("a page with another utm_source", way("/about?utm_source=b"), "hit")
        self.command("purge", "pages", f"http://127.0.0.1:{WEB}/news/1")
        self.say("after a purge of its address", (way("/news/1"), way("/news/2")), ("miss", "hit"))
        self.command("purge", "pages", "--tag", "news")
        self.say("after a purge of its tag", (way("/news/2"), way("/about")), ("miss", "hit"))
        self.command("purge", "pages", f"http://127.0.0.1:{WEB}/ab*")
        self.say("after a purge of what begins so", (way("/about"), way("/news/2")), ("miss", "hit"))

    def large(self) -> None:
        middle = 1024 * 1024 + 5
        _, _, body = ask("/large.bin", range=f"bytes={middle}-{middle + 99}")
        self.say("100 bytes of 20 MB are right", body == LARGE[middle : middle + 100], True)
        self.say("requests for that", Backend.asked["/large.bin"], 1)
        self.say("all 20 MB are right", ask("/large.bin")[2] == LARGE, True)
        self.say("requests for all parts", Backend.asked["/large.bin"], 20)

    def run(self) -> None:
        server = Server(("127.0.0.1", BACKEND), Backend)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        process = self.start()
        try:
            self.files()
            self.crowd()
            self.purges()
            self.large()
            print("\n" + self.command("status").split("\n\n")[2] + "\n")
            way("/soon")
            time.sleep(1.2)
            Backend.is_dead = True
            server.shutdown()
            server.server_close()
            self.say("an expired page without a backend", way("/soon"), "stale")
            process.terminate()
            process.wait(20)
            process = self.start()
            time.sleep(0.5)
            self.say("a page from disk after a restart, still without one", way("/news/2"), "hit")
            self.say("a page that was never there", ask("/other")[0], 502)
        finally:
            process.terminate()
            process.wait(20)


if __name__ == "__main__":
    if not PROGRAM.exists():
        sys.exit("build it first: cargo build --release")
    os.environ["no_proxy"] = "*"
    with tempfile.TemporaryDirectory() as name:
        demo = Demo(Path(name).resolve())
        demo.run()
    print("Passed." if demo.good else "FAILED.")
    sys.exit(not demo.good)
