"""Step 6: a browser moves to HTTP/3 by itself, and a download goes on in another network.

Usage: python3 demos/step_6.py

Between the clients and the gateway is a small relay. When it "changes the network", everything
goes on from another address, and what was open over TCP is gone, as when a laptop leaves its Wi-Fi.

A Chrome or Chromium that is installed plays the browser, in a new profile and without a window. It
also asks for what is installed of other HTTP/3 programs: curl with HTTP/3, and the Python packages
aioquic and curl_cffi (python3 -m pip install aioquic curl_cffi, best in a virtual environment).
"""

from __future__ import annotations

import asyncio
import base64
import glob
import hashlib
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
GATEWAY, BACKEND, RELAY = 18473, 18474, 18475
HOST = "shop.test"
ORIGIN = f"https://{HOST}:{RELAY}"
PIECE = bytes(range(256)) * 256
PIECES = 200

CONFIG = f"""\
[[certificates]]
name = "shop"
certificate = "{{folder}}/tls/shop.pem"
key = "{{folder}}/tls/shop.key"

# HTTP/3 comes with TLS. Only the port has to be said here, because the clients see that of the relay.
[[listeners]]
address = "127.0.0.1:{GATEWAY}"
http3_port = {RELAY}
tls = {{ certificates = ["shop"], early_data = true }}

[[virtual_servers]]
name = "shop"
listen = "127.0.0.1:{GATEWAY}"
rules = [{{ headers = {{ set = {{ X-Version = "${{version}}", X-Quantum = "${{tls.post_quantum}}" }} }} }}]
routes = [{{ path = "/", pool = "shop" }}]

[[pools]]
name = "shop"
servers = ["127.0.0.1:{BACKEND}"]

[metrics]
listen = "127.0.0.1:0"

[admin]
socket = "{{folder}}/api"
"""

PAGE = """<!doctype html><title>shop</title><script>
const say = (what) => fetch("/result", {method: "POST", body: JSON.stringify(what)});
const who = async () => (await fetch("/who", {cache: "no-store"})).json();
(async () => {
  const versions = ["FIRST"];
  for (let i = 0; i < 40 && versions.at(-1) !== "3"; i++) {
    versions.push((await who()).version);
    await new Promise((next) => setTimeout(next, 100));
  }
  const reader = (await fetch("/file")).body.getReader();
  let bytes = 0, good = true, moved = false;
  for (let part; !(part = await reader.read()).done;) {
    for (let i = 0; i < part.value.length; i += 997) good &&= part.value[i] === (bytes + i) % 256;
    bytes += part.value.length;
    if (!moved && bytes > 2e6) { moved = true; await fetch("/move", {method: "POST"}); }
  }
  await say({versions, bytes, good, after: await who()});
})().catch((error) => say({error: String(error)}));
</script>"""


class Relay:
    """Passes everything on, until the network changes."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.streams: set[asyncio.StreamWriter] = set()
        self.ways: dict[tuple[str, int], asyncio.DatagramTransport] = {}
        self.moves = 0
        ready = threading.Event()
        threading.Thread(target=self.run, args=(ready,), daemon=True).start()
        ready.wait(10)

    def run(self, ready: threading.Event) -> None:
        relay = self

        class Inside(asyncio.DatagramProtocol):
            def connection_made(self, transport: asyncio.DatagramTransport) -> None:
                relay.inside = transport

            def datagram_received(self, data: bytes, client: tuple[str, int]) -> None:
                asyncio.ensure_future(relay.send(data, client))

        async def start() -> None:
            await asyncio.start_server(self.tcp, "127.0.0.1", RELAY)
            await self.loop.create_datagram_endpoint(Inside, ("127.0.0.1", RELAY))
            ready.set()

        self.loop.run_until_complete(start())
        self.loop.run_forever()

    async def send(self, data: bytes, client: tuple[str, int]) -> None:
        inside = self.inside

        class Outside(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, _: object) -> None:
                inside.sendto(data, client)

        if client not in self.ways:
            way = await self.loop.create_datagram_endpoint(Outside, remote_addr=("127.0.0.1", GATEWAY))
            self.ways.setdefault(client, way[0])
        self.ways[client].sendto(data)

    async def tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        other_reader, other_writer = await asyncio.open_connection("127.0.0.1", GATEWAY)
        self.streams |= {writer, other_writer}

        async def copy(source: asyncio.StreamReader, to: asyncio.StreamWriter) -> None:
            try:
                while data := await source.read(65536):
                    to.write(data)
                    await to.drain()
                to.close()
            except OSError:
                pass

        await asyncio.gather(copy(reader, other_writer), copy(other_reader, writer))

    def move(self) -> None:
        """Every client has another address from now on, and its TCP connections are gone."""

        def change() -> None:
            self.moves += 1
            for way in self.ways.values():
                way.close()
            self.ways.clear()
            for stream in self.streams:
                stream.transport.abort()
            self.streams.clear()

        self.loop.call_soon_threadsafe(change)


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    relay: Relay
    results: list[dict[str, object]] = []

    def log_message(self, *_: object) -> None:
        pass

    def answer(self, body: bytes, kind: str = "application/json") -> None:
        self.send_response(200)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/file":
            self.send_response(200)
            self.send_header("content-length", str(PIECES * len(PIECE)))
            self.end_headers()
            try:
                for _ in range(PIECES):
                    self.wfile.write(PIECE)
                    time.sleep(0.01)
            except OSError:
                # The client over TCP is gone, as it should be.
                self.close_connection = True
        elif self.path == "/who":
            said = {"version": self.headers["x-version"], "quantum": self.headers["x-quantum"]}
            said["early"] = self.headers["early-data"]
            self.answer(json.dumps(said).encode())
        else:
            # A quick browser moves before its first question, so the page itself says how it came.
            self.answer(PAGE.replace("FIRST", self.headers["x-version"]).encode(), "text/html")

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        if self.path == "/move":
            self.relay.move()
        if self.path == "/result":
            self.results.append(json.loads(body))
        self.answer(json.dumps({"bytes": len(body)}).encode())


def find_browser() -> str | None:
    names = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser")
    paths = [path for name in names if (path := shutil.which(name))]
    paths += glob.glob("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    paths += glob.glob("/Applications/Chromium.app/Contents/MacOS/Chromium")
    paths += glob.glob("/opt/pw-browsers/chromium")
    return next((path for path in paths if os.path.exists(path)), None)


def clean() -> dict[str, str]:
    """No proxy may stand between the parts of this demo."""
    return {name: value for name, value in os.environ.items() if "proxy" not in name.lower()}


def check(what: str, good: bool) -> bool:
    print(f"{'ok   ' if good else 'WRONG'} {what}")
    return good


def browse(folder: Path, browser: str) -> bool:
    key = ["openssl", "x509", "-in", folder / "tls/shop.pem", "-pubkey", "-noout"]
    pem = subprocess.run(key, capture_output=True, text=True, check=True).stdout
    lines = [line for line in pem.splitlines() if "-----" not in line]
    digest = hashlib.sha256(base64.b64decode("".join(lines))).digest()
    command = [
        browser,
        "--headless=new",
        "--no-first-run",
        "--no-proxy-server",
        f"--user-data-dir={folder}/profile",
        f"--host-resolver-rules=MAP {HOST} 127.0.0.1",
        # Our certificate isn't from a public authority. The first option is for TCP. For QUIC,
        # Chrome only takes one from hosts that are named here. Their port is another one, so that
        # nothing makes it use HTTP/3 for the real one.
        f"--ignore-certificate-errors-spki-list={base64.b64encode(digest).decode()}",
        f"--origin-to-force-quic-on={HOST}:1",
        f"{ORIGIN}/",
    ]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        command.insert(1, "--no-sandbox")
    log = (folder / "browser.log").open("wb")
    running = subprocess.Popen(command, env=clean(), stdout=log, stderr=log)
    start = time.monotonic()
    while not Backend.results and time.monotonic() < start + 60:
        time.sleep(0.1)
    running.terminate()
    running.wait(20)
    if not Backend.results:
        return check("the browser said nothing within a minute", False)
    said = Backend.results.pop()
    if "error" in said:
        return check(f"the browser failed: {said['error']}", False)
    versions, after = said["versions"], said["after"]
    size = PIECES * len(PIECE)
    good = [
        check(f"the browser began with HTTP/{versions[0]}", versions[0] == "2"),
        check(f"and moved to HTTP/{versions[-1]} by itself", versions[-1] == "3"),
        check(
            f"its download went on in another network: {said['bytes'] / 1e6:.1f} MB, all right",
            said["bytes"] == size and said["good"] is True,
        ),
        check("and it still speaks HTTP/3", after["version"] == "3"),
        check("with keys that a quantum computer can't find", after["quantum"] == "yes"),
    ]
    return all(good)


def tcp_breaks(relay: Relay) -> bool:
    """The same download over HTTP/2, which needs the address to stay."""
    command = ["curl", "-sk", "--http2", "--noproxy", "*", "--resolve", f"{HOST}:{RELAY}:127.0.0.1"]
    command += ["-o", os.devnull, "-w", "%{size_download}", f"{ORIGIN}/file"]
    running = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    time.sleep(0.7)
    relay.move()
    size = int(running.communicate(timeout=30)[0])
    lost = running.returncode != 0 and size < PIECES * len(PIECE)
    return check(f"over HTTP/2 the same download broke off after {size / 1e6:.1f} MB", lost)


def with_curl(folder: Path) -> bool | None:
    said = subprocess.run(["curl", "--version"], capture_output=True, text=True).stdout
    if "HTTP3" not in said:
        return None
    command = ["curl", "-s", "--http3-only", "--noproxy", "*", "--cacert", folder / "tls/authority.pem"]
    command += ["--resolve", f"{HOST}:{RELAY}:127.0.0.1", f"{ORIGIN}/who"]
    answer = subprocess.run(command, capture_output=True, text=True, timeout=30).stdout
    return check(f"curl: {answer}", '"version": "3"' in answer)


def with_curl_cffi(folder: Path) -> bool | None:
    if not importlib.util.find_spec("curl_cffi"):
        return None
    from curl_cffi import CurlOpt, requests

    to = [f"{HOST}:{RELAY}:127.0.0.1"]
    session = requests.Session(
        verify=str(folder / "tls/authority.pem"), curl_options={CurlOpt.RESOLVE: to}, trust_env=False
    )
    who = session.get(f"{ORIGIN}/who", http_version="v3only").json()
    file = session.get(f"{ORIGIN}/file", http_version="v3only").content
    sent = session.post(f"{ORIGIN}/up", data=b"x" * 3_000_000, http_version="v3only").json()
    good = who["version"] == "3" and file == PIECE * PIECES and sent["bytes"] == 3_000_000
    return check("ngtcp2 (curl_cffi): a request, a download and an upload", good)


def with_aioquic(folder: Path) -> bool | None:
    if not importlib.util.find_spec("aioquic"):
        return None
    from aioquic.asyncio import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration

    class Client(QuicConnectionProtocol):
        def __init__(self, *arguments, **options) -> None:
            super().__init__(*arguments, **options)
            self.http = H3Connection(self._quic)
            self.waiting: dict[int, tuple[bytearray, asyncio.Future]] = {}

        def quic_event_received(self, event) -> None:
            for one in self.http.handle_event(event):
                if isinstance(one, (HeadersReceived, DataReceived)):
                    body, over = self.waiting[one.stream_id]
                    body += getattr(one, "data", b"")
                    if one.stream_ended:
                        over.set_result(bytes(body))

        async def get(self, path: str) -> bytes:
            stream = self._quic.get_next_available_stream_id()
            over = asyncio.get_running_loop().create_future()
            self.waiting[stream] = (bytearray(), over)
            head = {":method": "GET", ":scheme": "https", ":path": path}
            head[":authority"] = f"{HOST}:{RELAY}"
            fields = [(name.encode(), value.encode()) for name, value in head.items()]
            self.http.send_headers(stream, fields, end_stream=True)
            self.transmit()
            return await asyncio.wait_for(over, 30)

    async def talk() -> list[bool]:
        config = QuicConfiguration(alpn_protocols=H3_ALPN, server_name=HOST)
        config.load_verify_locations(str(folder / "tls/authority.pem"))
        tickets: list[object] = []
        options = {"configuration": config, "create_protocol": Client}
        options["session_ticket_handler"] = tickets.append
        async with connect("127.0.0.1", RELAY, **options) as client:
            many = await asyncio.gather(*(client.get("/who") for _ in range(500)))
            good = [check("aioquic: 500 requests at once", all(b'"3"' in one for one in many))]
            client.request_key_update()
            client.change_connection_id()
            whole = await client.get("/file") == PIECE * PIECES
            good.append(check("aioquic: a download with new keys and a new connection id", whole))
        config.session_ticket = tickets[-1]
        async with connect("127.0.0.1", RELAY, wait_connected=False, **options) as client:
            early = json.loads(await client.get("/who"))["early"] == "1"
            good.append(check("aioquic: when it comes back, its first packet has a request", early))
        return good

    return all(asyncio.run(talk()))


def main() -> int:
    if not PROGRAM.exists():
        print("Build it first: cargo build --release", file=sys.stderr)
        return 1
    ports = map(str, (GATEWAY, BACKEND, RELAY))
    if subprocess.run([sys.executable, ENGINE / "demos/check_ports.py", *ports]).returncode:
        return 1
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:
        folder = Path(name)
        for arguments in (["create", folder / "tls", "--classic"], ["sign", folder / "tls", "shop", HOST]):
            command = [PROGRAM, "authority", *arguments]
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        (folder / "gateway.toml").write_text(CONFIG.replace("{folder}", name))
        ThreadingHTTPServer.request_queue_size = socket.SOMAXCONN
        backend = ThreadingHTTPServer(("127.0.0.1", BACKEND), Backend)
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        log = folder / "log"
        gateway = subprocess.Popen([PROGRAM, "run", folder / "gateway.toml"], stderr=log.open("wb"))
        good = []
        try:
            time.sleep(1)
            Backend.relay = Relay()
            if browser := find_browser():
                good.append(browse(folder, browser))
            else:
                print("There is no Chrome or Chromium, so nobody plays the browser.")
            good.append(tcp_breaks(Backend.relay))
            for ask, name in ((with_curl, "curl with HTTP/3"), (with_curl_cffi, "curl_cffi"), (with_aioquic, "aioquic")):
                result = ask(folder)
                if result is None:
                    print(f"Not installed, so left out: {name}")
                else:
                    good.append(result)
            status = [PROGRAM, "status", folder / "api"]
            print("\n" + subprocess.run(status, capture_output=True, text=True, check=True).stdout)
        finally:
            gateway.terminate()
            gateway.wait(40)
            if not all(good):
                print(log.read_text())
    print("Passed." if good and all(good) else "Not passed.")
    return 0 if good and all(good) else 1


if __name__ == "__main__":
    sys.exit(main())
