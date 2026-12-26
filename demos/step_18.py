"""Step 18: two gateways work as one. One of them dies under load, and clients only have to connect
again: they keep their server, their limits and their TLS session. Then the other gets a new
program without losing a request.

Usage: python3 demos/step_18.py
Needs the command openssl. `demos/moving_address.py` shows the address that moves with it.
"""

from __future__ import annotations

import http.client
import json
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
WEB = {"a": 18473, "b": 18474}
SERVERS = [18477, 18478, 18479]
VISITORS = 24
PAUSE = 0.02

CONFIG = """\
[cluster]
secret_file = "{folder}/secret"
silence_seconds = 1
members = [
  {{ name = "a", address = "127.0.0.1:18475", values = {{ web = "127.0.0.1:18473" }} }},
  {{ name = "b", address = "127.0.0.1:18476", values = {{ web = "127.0.0.1:18474" }} }},
]

[admin]
socket = "{folder}/${{gateway.name}}.api"

[[certificates]]
name = "shop"
certificate = "{folder}/cert.pem"
key = "{folder}/key.pem"
serve = ["*"]

[[listeners]]
address = "${{gateway.web}}"
tls = {{ certificates = ["shop"] }}

[[virtual_servers]]
name = "shop"
listen = "${{gateway.web}}"
routes = [
  {{ path = "/", pool = "shop" }},
  {{ path = "/limited", pool = "shop", rules = [{{ limit = "few" }}] }},
]

[[limiters]]
name = "few"
by = "header:x-visitor"
requests = 1                       # each second
burst = 20

[[pools]]
name = "shop"
servers = ["127.0.0.1:18477", "127.0.0.1:18478", "127.0.0.1:18479"]
balance = "random"
sticky = {{ by = "header:x-visitor" }}
"""


class Shop(BaseHTTPRequestHandler):
    """Says which server it is. The baskets of its visitors are only in its own memory."""

    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        body = str(self.server.server_address[1]).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 200
    daemon_threads = True

    def handle_error(self, *_: object) -> None:
        """The gateway that is killed doesn't say goodbye to its servers either."""


def trust() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    return context


class Visitor(threading.Thread):
    """Asks again and again over one connection. When that breaks, it goes to the other gateway,
    as a browser does with a name that has two addresses."""

    def __init__(self, number: int, stop: threading.Event, gateways: list[str]) -> None:
        super().__init__(daemon=True)
        self.name_, self.stop, self.gateways = f"visitor-{number}", stop, list(gateways)
        self.servers: set[str] = set()
        self.wrong: list[str] = []
        self.requests = self.reconnects = 0
        self.longest = 0.0

    def run(self) -> None:
        context, connection, good = trust(), None, time.monotonic()
        while not self.stop.is_set():
            try:
                if connection is None:
                    port = WEB[self.gateways[0]]
                    connection = http.client.HTTPSConnection(
                        "127.0.0.1", port, timeout=5, context=context
                    )
                connection.request("GET", "/", headers={"X-Visitor": self.name_})
                answer = connection.getresponse()
                body = answer.read().decode()
            except (OSError, http.client.HTTPException):
                self.reconnects += 1
                self.gateways.append(self.gateways.pop(0))
                connection = None
                continue
            now = time.monotonic()
            self.longest, good = max(self.longest, now - good), now
            self.requests += 1
            if answer.status == 200:
                self.servers.add(body)
            else:
                self.wrong.append(f"{answer.status} {body}")
            if answer.will_close:
                connection = None
            time.sleep(PAUSE)


def limentin(*words: object) -> str:
    run = [str(PROGRAM), *map(str, words)]
    done = subprocess.run(run, capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    return done.stdout


def ask(gateway: str, path: str = "/", visitor: str = "one") -> tuple[int, str]:
    connection = http.client.HTTPSConnection(
        "127.0.0.1", WEB[gateway], timeout=5, context=trust()
    )
    connection.request("GET", path, headers={"X-Visitor": visitor})
    answer = connection.getresponse()
    return answer.status, answer.read().decode()


class Local(http.client.HTTPConnection):
    """The config API of a gateway, by its socket."""

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(self.host)


def get(api: Path, path: str) -> str:
    connection = Local(str(api))
    connection.request("GET", path, headers={"Host": "limentin"})
    return connection.getresponse().read().decode()


def wait_until(what: str, check: object) -> float:
    begin = time.monotonic()
    while time.monotonic() < begin + 15:
        try:
            if check():
                return time.monotonic() - begin
        except (OSError, AssertionError, http.client.HTTPException):
            pass
        time.sleep(0.05)
    raise AssertionError(f"still not: {what}")


def tickets() -> tuple[bool, bool]:
    """Whether the first visit to `a` goes on with a TLS session, and whether the next one to `b`
    does."""
    context = trust()

    def visit(gateway: str, session: ssl.SSLSession | None) -> tuple[ssl.SSLSession, bool]:
        plain = socket.create_connection(("127.0.0.1", WEB[gateway]), timeout=5)
        raw = context.wrap_socket(plain, session=session)
        raw.sendall(b"GET / HTTP/1.1\r\nHost: shop\r\nConnection: close\r\n\r\n")
        while raw.recv(4096):
            pass
        found = raw.session, raw.session_reused
        raw.close()
        return found

    session, first = visit("a", None)
    _, second = visit("b", session)
    return first, second


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="limentin-") as name:
        demo(Path(name))


def demo(folder: Path) -> None:
    run = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
    run += ["-nodes", "-subj", "/CN=shop", "-days", "2"]
    run += ["-keyout", folder / "key.pem", "-out", folder / "cert.pem"]
    subprocess.run(run, check=True, capture_output=True)
    (folder / "secret").write_text("not a real secret, but long enough\n")
    config = CONFIG.format(folder=folder)
    for port in SERVERS:
        threading.Thread(target=Server(("127.0.0.1", port), Shop).serve_forever, daemon=True).start()
    running: dict[str, subprocess.Popen[bytes]] = {}
    logs = (folder / "log").open("wb")

    def start(gateway: str) -> None:
        file = folder / f"{gateway}.toml"
        file.write_text(CONFIG.format(folder=folder))
        run = [PROGRAM, "run", file, "--name", gateway]
        running[gateway] = subprocess.Popen(run, stdout=logs, stderr=logs)

    def together(gateway: str, count: int) -> bool:
        members = json.loads(get(folder / f"{gateway}.api", "/status"))["cluster"]["others"]
        return sum(bool(one.get("is_here")) for one in members) == count

    stop = threading.Event()
    try:
        start("a")
        start("b")
        wait_until("both are there", lambda: together("a", 1) and together("b", 1))

        print("12 requests to each gateway at once, for a limit of 20 and one more each second")
        for gateway in ("a", "b"):
            answers = Counter(ask(gateway, "/limited")[0] for _ in range(12))
            print(f"  {gateway}: {dict(answers)}")
            time.sleep(0.3)
        assert 8 <= answers[200] <= 10, "b knows what a let through"

        first, second = tickets()
        print(f"\nA TLS session of a goes on at b: {second}")
        assert not first and second

        print("\nA change of the config at a, then the same question to b")
        changed = config.replace("burst = 20", "burst = 90")
        (folder / "a.toml").write_text(changed)
        limentin("reload", folder / "a.api")
        answers = Counter(ask("b", "/limited", "two")[0] for _ in range(60))
        print(f"  60 requests at once are fine now: {dict(answers)}")
        assert answers == {200: 60}

        print(f"\n{VISITORS} visitors, each with a basket on one of three servers")
        visitors = [Visitor(number, stop, ["a", "b"]) for number in range(VISITORS)]
        for one in visitors:
            one.start()
        time.sleep(2)
        before = sum(one.requests for one in visitors)
        running["a"].send_signal(signal.SIGKILL)
        running.pop("a").wait()
        print("  a is killed")
        time.sleep(3)
        after = sum(one.requests for one in visitors)
        longest = max(one.longest for one in visitors)
        print(f"  {before} answers before, {after - before} after")
        print(f"  longest wait: {longest * 1000:.0f} ms, connected again: "
              f"{Counter(one.reconnects for one in visitors)}")
        assert all(one.reconnects == 1 and not one.wrong for one in visitors)
        moved = [one.name_ for one in visitors if len(one.servers) != 1]
        print(f"  visitors that lost their basket: {len(moved)}")
        assert not moved
        used = {server for one in visitors for server in one.servers}
        assert len(used) == len(SERVERS), used

        print("\nb starts its program again, with its visitors on it")
        limentin("upgrade", folder / "b.api")
        old = running.pop("b")
        time.sleep(1)
        begun = sum(one.requests for one in visitors)
        old.wait(40)
        time.sleep(1)
        print(f"  the old process has ended with {old.returncode}, "
              f"{sum(one.requests for one in visitors) - begun} answers since")
        assert old.returncode == 0
        lost = sum(one.reconnects - 1 for one in visitors)
        print(f"  requests that got no answer: {lost}")
        assert lost == 0 and all(not one.wrong for one in visitors)
        assert all(len(one.servers) == 1 for one in visitors)

        print("\na comes back with its old file, and gets the config that b has")
        start("a")
        wait_until("both are there", lambda: together("a", 1) and together("b", 1))
        wait_until("one config", lambda: "burst = 90" in get(folder / "a.api", "/config"))
        servers = {one.name_: next(iter(one.servers)) for one in visitors}
        assert all(ask("a", "/", name)[1] == server for name, server in servers.items())
        print("  and it knows where every visitor belongs")
        print("\nPassed.")
    except BaseException:
        logs.flush()
        print((folder / "log").read_text()[-3000:])
        raise
    finally:
        stop.set()
        for one in running.values():
            one.terminate()
        # The one that took over from b isn't our child.
        subprocess.run(["pkill", "-f", f"{folder}/b.toml"], check=False)
        for one in running.values():
            one.wait(20)


if __name__ == "__main__":
    main()
