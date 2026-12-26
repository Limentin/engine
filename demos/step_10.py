"""Step 10: plugins that loop, crash and eat memory, are replaced and removed, while clients go on.

Usage: python3 demos/step_10.py

It uses the plugin of the tests, `crates/plugin-host/tests/plugin.wasm`, whose source is next to it.
"""

from __future__ import annotations

import http.client
import shutil
import statistics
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
PLUGIN = ENGINE / "crates/plugin-host/tests/plugin.wasm"
WEB, BACKEND = 18473, 18474

CONFIG = f"""\
[admin]
socket = "{{folder}}/admin.sock"

[[virtual_servers]]
name = "web"
listen = "127.0.0.1:{WEB}"
routes = [
  {{{{ path = "/plain", pool = "web" }}}},
  {{{{ path = "/", pool = "web", rules = [{{rule}}] }}}},
]

[[pools]]
name = "web"
servers = ["127.0.0.1:{BACKEND}"]
"""
USED = """
[[plugins]]
name = "test"
file = "{folder}/plugin.wasm"
settings = {{ more = "{more}" }}
cpu_ms = 100
memory_mb = 64
"""


class Server(ThreadingHTTPServer):
    request_queue_size = 100
    daemon_threads = True


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Head and body go out together, or the system waits 40 ms between them.
    wbufsize = -1

    def do_GET(self) -> None:
        body = self.path.encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        pass


class Clients:
    """They ask for the same thing all the time, each over one connection."""

    def __init__(self, path: str, count: int) -> None:
        self.path = path
        self.answers: Counter[object] = Counter()
        self.times: list[float] = []
        self.running = True
        self.threads = [threading.Thread(target=self.run) for _ in range(count)]
        for thread in self.threads:
            thread.start()

    def run(self) -> None:
        client = http.client.HTTPConnection("127.0.0.1", WEB, timeout=20)
        while self.running:
            start = time.monotonic()
            try:
                client.request("GET", self.path)
                answer = client.getresponse()
                answer.read()
                self.answers[answer.status] += 1
            except (OSError, http.client.HTTPException) as error:
                self.answers[type(error).__name__] += 1
                client.close()
            self.times.append(time.monotonic() - start)
            time.sleep(0.002)

    def stop(self) -> None:
        self.running = False
        for thread in self.threads:
            thread.join()

    def slow(self) -> float:
        """What 99 of 100 were faster than, in milliseconds."""
        return statistics.quantiles(self.times, n=100)[98] * 1000


class Demo:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.good = True

    def say(self, what: str, got: object, wanted: object) -> None:
        fine = got == wanted
        self.good &= fine
        print(f"{'ok   ' if fine else 'WRONG'} {what}: {got}" + ("" if fine else f", not {wanted}"))

    def write(self, more: str | None) -> None:
        rule = "" if more is None else '{ plugin = "test" }'
        text = CONFIG.format(folder=self.folder, rule=rule)
        if more is not None:
            text += USED.format(folder=self.folder, more=more)
        (self.folder / "limentin.toml").write_text(text)

    def reload(self) -> bool:
        command = [PROGRAM, "reload", self.folder / "admin.sock"]
        return subprocess.run(command, capture_output=True).returncode == 0

    def ask(self, path: str) -> tuple[int, str, str]:
        client = http.client.HTTPConnection("127.0.0.1", WEB, timeout=20)
        client.request("GET", path)
        answer = client.getresponse()
        return answer.status, answer.headers.get("x-answer", ""), answer.read().decode()

    def run(self) -> None:
        everybody = [Clients("/plain", 8), Clients("/old", 8)]
        time.sleep(1.5)
        alone = everybody[0].slow()
        looping = Clients("/loop", 4)
        everybody[0].times.clear()
        time.sleep(3)
        looping.stop()
        stopped = looping.answers[500]
        self.say("answers to requests that loop", set(looping.answers), {500})
        print(f"      {stopped} loops, stopped after {statistics.median(looping.times) * 1000:.0f} ms")
        print(f"      99% of the others needed at most {everybody[0].slow():.1f} ms, before {alone:.1f} ms")

        self.say("a plugin that crashes", self.ask("/panic")[0], 500)
        self.say("a plugin that eats memory", self.ask("/memory")[0], 500)
        self.say("a plugin that rewrites", self.ask("/old"), (200, "", "/new?by=plugin"))

        self.write("answer-head")
        self.say("a new plugin is taken", self.reload(), True)
        self.say("and marks the answers", self.ask("/old"), (200, "200", "/new?by=plugin"))
        self.write("bad settings")
        self.say("one that refuses to start is taken", self.reload(), False)
        self.say("and the last one stays", self.ask("/old"), (200, "200", "/new?by=plugin"))
        self.write(None)
        self.say("the plugin is removed", self.reload(), True)
        self.say("and nobody rewrites", self.ask("/old"), (200, "", "/old"))
        for clients in everybody:
            clients.stop()
            asked = clients.answers.total()
            self.say(f"answers to {asked} requests for {clients.path}", set(clients.answers), {200})


def main() -> int:
    checked = subprocess.run(
        [sys.executable, str(ENGINE / "demos/check_ports.py"), str(WEB), str(BACKEND)]
    )
    if checked.returncode:
        return 1
    subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=ENGINE, check=True)
    backend = Server(("127.0.0.1", BACKEND), Backend)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as name:
        demo = Demo(Path(name))
        shutil.copy(PLUGIN, demo.folder / "plugin.wasm")
        demo.write("")
        log = (demo.folder / "gateway.txt").open("w")
        command = [PROGRAM, "run", demo.folder / "limentin.toml"]
        gateway = subprocess.Popen(command, stderr=log)
        try:
            for _ in range(200):
                if (demo.folder / "admin.sock").exists():
                    break
                time.sleep(0.05)
            demo.run()
        finally:
            gateway.terminate()
            gateway.wait(40)
            log.close()
    print("Passed." if demo.good else "Not passed.")
    return 0 if demo.good else 1


if __name__ == "__main__":
    sys.exit(main())
