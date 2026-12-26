"""Step 7: a browser talks to a server over WebTransport, and a reload of the gateway doesn't matter.

Usage: python3 demos/step_7.py

Needs a Chrome or Chromium, which runs in a new profile and without a window, and the Python package
aioquic, which plays the three servers (python3 -m pip install aioquic, best in a virtual environment).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import glob
import hashlib
import importlib.util
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
GATEWAY, SHOP, ONE, OTHER, RESULTS = 18473, 18474, 18475, 18476, 18477
HOST = "shop.test"
ORIGIN = f"https://{HOST}:{GATEWAY}"

CONFIG = f"""\
[[certificates]]
name = "shop"
certificate = "{{folder}}/tls/shop.pem"
key = "{{folder}}/tls/shop.key"

[[listeners]]
address = "127.0.0.1:{GATEWAY}"
tls = {{ certificates = ["shop"] }}

[[virtual_servers]]
name = "shop"
listen = "127.0.0.1:{GATEWAY}"
rules = [{{ answer_headers = {{ set = {{ X-Config = "first" }} }} }}]
routes = [
  {{ path = "/", pool = "shop" }},
  {{ path = "/live", pool = "live", webtransport = {{ streams = 50, idle_seconds = 60 }} }},
]

# HTTP/3 as long as UDP gets through, and TCP otherwise.
[[pools]]
name = "shop"
servers = ["127.0.0.1:{SHOP}"]
http3 = true
tls = {{ name = "{HOST}", authorities = "{{folder}}/tls/authority.pem" }}

# Everybody in one room meets at the same server.
[[pools]]
name = "live"
servers = ["127.0.0.1:{ONE}", "127.0.0.1:{OTHER}"]
balance = "hash"
hash = "path"
http3 = "only"
tls = {{ name = "{HOST}", authorities = "{{folder}}/tls/authority.pem" }}

[[access_logs]]
file = "{{folder}}/access.log"
fields = {{ path = "${{path}}", status = "${{status}}", server = "${{server}}", streams = "${{session.streams}}", datagrams = "${{session.datagrams}}", from_client = "${{bytes_received}}", to_client = "${{bytes_sent}}", end = "${{session.end}}" }}

[limits]
shutdown_timeout_seconds = 4

[metrics]
listen = "127.0.0.1:0"

[admin]
socket = "{{folder}}/api"
"""

PAGE = """<!doctype html><title>live</title><script>
const tell = (what) => fetch("http://127.0.0.1:RESULTS/", {method: "POST", mode: "no-cors", body: JSON.stringify(what)});
const text = new TextDecoder(), bytes = new TextEncoder();
const readAll = async (readable) => new Uint8Array(await new Response(readable).arrayBuffer());

async function open(room) {
  const session = new WebTransport(`https://${location.host}/live/${room}`);
  await session.ready;
  // The server says who it is on a stream that it opens itself.
  const news = await session.incomingUnidirectionalStreams.getReader().read();
  return [session, JSON.parse(text.decode(await readAll(news.value)))];
}

// A long message on a stream of its own, and the same back.
async function echo(session, size) {
  const sent = new Uint8Array(size).map((_, i) => i % 251);
  const stream = await session.createBidirectionalStream();
  const writer = stream.writable.getWriter();
  const [back] = await Promise.all([readAll(stream.readable), writer.write(sent).then(() => writer.close())]);
  return back.length === size && back.every((byte, i) => byte === i % 251);
}

async function pings(session, count) {
  const writer = session.datagrams.writable.getWriter(), reader = session.datagrams.readable.getReader();
  let good = 0;
  for (let i = 0; i < count; i++) {
    writer.write(bytes.encode(`ping ${i}`));
    const back = await Promise.race([reader.read(), new Promise((next) => setTimeout(next, 500))]);
    good += back !== undefined && text.decode(back.value) === `ping ${i}`;
  }
  writer.releaseLock(); reader.releaseLock();
  return good;
}

(async () => {
  const [session, who] = await open("blue");
  const streams = await Promise.all([1, 100, 1e5, 1e6, 3e6].map((size) => echo(session, size)));
  await tell({step: "talk", who, streams, pings: await pings(session, 100)});
  // The gateway gets another config now.
  let config = "first";
  for (; config === "first"; await new Promise((next) => setTimeout(next, 100))) {
    config = (await fetch("/who", {cache: "no-store"})).headers.get("x-config");
  }
  const after = await echo(session, 1e6);
  const others = [];
  for (const room of ["blue", "blue", "red", "green", "pink"]) {
    const [other, said] = await open(room);
    others.push([room, said.port]);
    other.close({closeCode: 7, reason: "enough"});
  }
  await tell({step: "reload", config, after, pings: await pings(session, 20), others});
  session.draining?.then(() => tell({step: "draining"}));
  const {closeCode, reason} = await session.closed;
  await tell({step: "closed", closeCode, reason});
})().catch((error) => tell({step: "error", error: String(error)}));
</script>"""


class Results(BaseHTTPRequestHandler):
    """Hears from the page, also when the gateway is gone."""

    steps: list[dict[str, object]] = []

    def log_message(self, *_: object) -> None:
        pass

    def do_POST(self) -> None:
        self.steps.append(json.loads(self.rfile.read(int(self.headers["content-length"]))))
        self.send_response(204)
        self.end_headers()


def serve(port: int, folder: Path) -> None:
    """One server: HTTP/3 with WebTransport, and HTTP/1 on the same port of TCP."""
    from aioquic.asyncio import serve as listen
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DatagramReceived, HeadersReceived, WebTransportStreamDataReceived
    from aioquic.quic.configuration import QuicConfiguration

    def answer(path: str, version: str) -> tuple[bytes, bytes]:
        if path == "/who":
            return b"application/json", json.dumps({"version": version, "port": port}).encode()
        return b"text/html", PAGE.replace("RESULTS", str(RESULTS)).encode()

    class Server(QuicConnectionProtocol):
        http = None

        def quic_event_received(self, event: object) -> None:
            self.http = self.http or H3Connection(self._quic, enable_webtransport=True)
            for one in self.http.handle_event(event):
                if isinstance(one, HeadersReceived):
                    head = {name.decode(): value.decode() for name, value in one.headers}
                    if head.get(":protocol") == "webtransport":
                        self.welcome(one.stream_id, head[":path"])
                    else:
                        kind, body = answer(head[":path"], "3")
                        self.http.send_headers(one.stream_id, [(b":status", b"200"), (b"content-type", kind)])
                        self.http.send_data(one.stream_id, body, True)
                elif isinstance(one, WebTransportStreamDataReceived):
                    self._quic.send_stream_data(one.stream_id, one.data, one.stream_ended)
                elif isinstance(one, DatagramReceived):
                    self.http.send_datagram(one.stream_id, one.data)
            self.transmit()

        def welcome(self, session: int, path: str) -> None:
            self.http.send_headers(session, [(b":status", b"200")])
            stream = self.http.create_webtransport_stream(session, is_unidirectional=True)
            self._quic.send_stream_data(stream, json.dumps({"port": port, "path": path}).encode(), True)

    class OverTcp(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_: object) -> None:
            pass

        def do_GET(self) -> None:
            kind, body = answer(self.path, "1.1")
            self.send_response(200)
            self.send_header("content-type", kind.decode())
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    files = folder / "tls/shop.pem", folder / "tls/shop.key"
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(*files)
    tls.set_alpn_protocols(["http/1.1"])
    over_tcp = ThreadingHTTPServer(("127.0.0.1", port), OverTcp)
    over_tcp.socket = tls.wrap_socket(over_tcp.socket, server_side=True)
    threading.Thread(target=over_tcp.serve_forever, daemon=True).start()

    async def run() -> None:
        config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN, max_datagram_frame_size=65536)
        config.load_cert_chain(*files)
        server = await listen("127.0.0.1", port, configuration=config, create_protocol=Server)
        # A line on the standard input takes UDP away, as a firewall would.
        await asyncio.to_thread(sys.stdin.readline)
        server._transport.pause_reading()
        await asyncio.Event().wait()

    asyncio.run(run())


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


def browse(folder: Path, browser: str) -> subprocess.Popen:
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
        # Our certificate isn't from a public authority.
        f"--ignore-certificate-errors-spki-list={base64.b64encode(digest).decode()}",
        f"--origin-to-force-quic-on={HOST}:{GATEWAY}",
        f"{ORIGIN}/",
    ]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        command.insert(1, "--no-sandbox")
    log = (folder / "browser.log").open("wb")
    return subprocess.Popen(command, env=clean(), stdout=log, stderr=log)


def wait_for(step: str) -> dict[str, object]:
    start = time.monotonic()
    while time.monotonic() < start + 60:
        for said in Results.steps:
            if said["step"] in (step, "error"):
                if said["step"] == "error":
                    raise RuntimeError(f"the page failed: {said['error']}")
                return said
        time.sleep(0.05)
    raise RuntimeError(f"the page never came to: {step}")


def who() -> dict[str, object]:
    command = ["curl", "-sk", "--noproxy", "*", "--resolve", f"{HOST}:{GATEWAY}:127.0.0.1", f"{ORIGIN}/who"]
    return json.loads(subprocess.run(command, capture_output=True, check=True, timeout=30).stdout)


def show(folder: Path, gateway: subprocess.Popen, servers: dict[int, subprocess.Popen]) -> list[bool]:
    good = [check("requests reach the server over HTTP/3", who()["version"] == "3")]
    said = wait_for("talk")
    first = said["who"]["port"]
    good.append(check(f"a browser has a session with the server on port {first}", first in (ONE, OTHER)))
    good.append(check("five streams at once came back whole, the longest with 3 MB", all(said["streams"])))
    good.append(check(f"{said['pings']} of 100 datagrams came back", said["pings"] >= 95))

    path = folder / "gateway.toml"
    path.write_text(path.read_text().replace('"first"', '"second"'))
    subprocess.run([PROGRAM, "reload", folder / "api"], check=True, stdout=subprocess.DEVNULL)
    said = wait_for("reload")
    whole = said["after"] is True and said["pings"] >= 18
    good.append(check(f"after a reload ({said['config']} config) the same session goes on", whole))
    rooms = said["others"]
    blue = {port for room, port in rooms if room == "blue"}
    text = ", ".join(f"{room} {port}" for room, port in rooms)
    good.append(check(f"everybody in one room meets at one server: {text}", blue == {first}))

    servers[SHOP].stdin.write(b"\n")
    servers[SHOP].stdin.flush()
    start = time.monotonic()
    versions = [who()["version"] for _ in range(5)]
    while versions[-1] == "3" and time.monotonic() < start + 40:
        time.sleep(0.5)
        versions.append(who()["version"])
    good.append(check(f"without UDP, requests go on over HTTP/{versions[-1]}", versions[-1] == "1.1"))

    gateway.terminate()
    said = wait_for("closed")
    ended = said["reason"] == "the gateway is going away"
    good.append(check(f"when the gateway stops, the page hears: {said['reason']!r}", ended))
    gateway.wait(40)
    print("\nThe sessions in the access log:")
    lines = (folder / "access.log").read_text().splitlines()
    sessions = [line for line in lines if "/live" in line]
    print("\n".join(sessions) + "\n")
    good.append(check("the log has a line for every session", len(sessions) == 6))
    return good


def main() -> int:
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("--serve", type=int, help=argparse.SUPPRESS)
    options.add_argument("--folder", type=Path, help=argparse.SUPPRESS)
    chosen = options.parse_args()
    if chosen.serve:
        serve(chosen.serve, chosen.folder)
        return 0
    browser = find_browser()
    for missing, text in (
        (not PROGRAM.exists(), "Build it first: cargo build --release"),
        (not browser, "This needs Chrome or Chromium."),
        (not importlib.util.find_spec("aioquic"), "This needs aioquic: python3 -m pip install aioquic"),
    ):
        if missing:
            print(text, file=sys.stderr)
            return 1
    ports = map(str, (GATEWAY, SHOP, ONE, OTHER, RESULTS))
    if subprocess.run([sys.executable, ENGINE / "demos/check_ports.py", *ports]).returncode:
        return 1
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:
        folder = Path(name)
        for arguments in (["create", folder / "tls", "--classic"], ["sign", folder / "tls", "shop", HOST]):
            command = [PROGRAM, "authority", *arguments]
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        (folder / "gateway.toml").write_text(CONFIG.replace("{folder}", name))
        results = ThreadingHTTPServer(("127.0.0.1", RESULTS), Results)
        threading.Thread(target=results.serve_forever, daemon=True).start()
        servers = {}
        for port in (SHOP, ONE, OTHER):
            command = [sys.executable, __file__, "--serve", str(port), "--folder", name]
            servers[port] = subprocess.Popen(command, stdin=subprocess.PIPE)
        time.sleep(1.5)
        log = folder / "log"
        gateway = subprocess.Popen([PROGRAM, "run", folder / "gateway.toml"], stderr=log.open("wb"))
        good = [False]
        running_browser = None
        try:
            time.sleep(1)
            running_browser = browse(folder, browser)
            good = show(folder, gateway, servers)
        except RuntimeError as error:
            check(str(error), False)
        finally:
            for running in filter(None, (running_browser, gateway, *servers.values())):
                running.terminate()
                running.wait(40)
            if not all(good):
                print(log.read_text())
    print("Passed." if all(good) else "Not passed.")
    return 0 if all(good) else 1


if __name__ == "__main__":
    sys.exit(main())
