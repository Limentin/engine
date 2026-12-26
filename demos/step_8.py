"""Step 8: a browser has calls with two media servers, through a gateway that never decrypts them.

Usage: python3 demos/step_8.py

Needs a Chrome or Chromium, which runs in a new profile and without a window, with an invented camera
and microphone. The Python package aiortc plays the media servers (python3 -m pip install aiortc, best
in a virtual environment).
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
GATEWAY, ONE, OTHER, NETWORK, RESULTS, PLAIN = 18473, 18474, 18475, 18476, 18477, 18478
HOST = "calls.test"
ORIGIN = f"https://{HOST}:{GATEWAY}"

CONFIG = f"""\
[[certificates]]
name = "calls"
certificate = "{{folder}}/tls/calls.pem"
key = "{{folder}}/tls/calls.key"

[[listeners]]
address = "127.0.0.1:{GATEWAY}"
tls = {{ certificates = ["calls"] }}

[[virtual_servers]]
name = "calls"
listen = ["127.0.0.1:{GATEWAY}", "127.0.0.1:{PLAIN}"]
routes = [
  {{ path = "/", pool = "media" }},
  {{ path = "/live", pool = "media", strip_prefix = true, webrtc = "calls" }},
]

# The same port as HTTP/3. Clients come through a bad network, which has another one.
[[webrtc]]
name = "calls"
listen = "127.0.0.1:{GATEWAY}"
public = "127.0.0.1:{NETWORK}"
silence_seconds = 5
relay = {{ listen = "127.0.0.1:{PLAIN}", urls = "turn:127.0.0.1:{PLAIN}?transport=tcp" }}

[[pools]]
name = "media"
servers = [
  {{ address = "127.0.0.1:{ONE}", state = "enabled" }},
  {{ address = "127.0.0.1:{OTHER}", state = "enabled" }},
]

[[access_logs]]
file = "{{folder}}/calls.log"
when = "protocol == 'webrtc'"
fields = {{ call = "${{call.id}}", server = "${{server}}", ms = "${{duration_ms}}", packets = "${{call.packets}}", lost = "${{call.lost}}", jitter_ms = "${{call.jitter_ms}}", client_ms = "${{call.client_ms}}", end = "${{call.end}}" }}

[limits]
shutdown_timeout_seconds = 3

[metrics]
listen = "127.0.0.1:0"

[admin]
socket = "{{folder}}/api"
"""

PAGE = """<!doctype html><title>calls</title><script>
const tell = (what) => fetch("http://127.0.0.1:RESULTS/", {method: "POST", mode: "no-cors", body: JSON.stringify(what)});
const wait = (time) => new Promise((next) => setTimeout(next, time));
let media;

function within(time, promise, what) {
  return Promise.race([promise, wait(time).then(() => { throw new Error(`${what} took too long`); })]);
}

// The way over TCP comes in Link headers, as WHIP says.
async function relays() {
  const links = (await fetch("/live/whip", {method: "OPTIONS"})).headers.get("link") ?? "";
  return [...links.matchAll(/<([^>]+)>; rel="ice-server"; username="([^"]+)"; credential="([^"]+)"/g)]
    .map(([, urls, username, credential]) => ({urls, username, credential}));
}

async function call(json, config = {}) {
  const peer = new RTCPeerConnection(config);
  media.getTracks().forEach((track) => peer.addTrack(track, media));
  const channel = peer.createDataChannel("talk");
  const words = [];
  channel.onmessage = ({data}) => words.shift()?.(data);
  const ask = (text) => within(9000, new Promise((next) => { words.push(next); channel.send(text); }), text);
  const opened = new Promise((next) => channel.onopen = next);
  await peer.setLocalDescription();
  const {type, sdp} = peer.localDescription;
  const answer = json
    ? await fetch("/live/offer", {method: "POST", headers: {"content-type": "application/json"}, body: JSON.stringify({type, sdp})})
    : await fetch("/live/whip", {method: "POST", headers: {"content-type": "application/sdp"}, body: sdp});
  if (!answer.ok) throw new Error(`status ${answer.status}`);
  await peer.setRemoteDescription(json ? await answer.json() : {type: "answer", sdp: await answer.text()});
  await within(20000, opened, "the way");
  const location = answer.headers.get("location") && new URL(answer.headers.get("location"), answer.url).href;
  return {peer, ask, location, port: +await ask("who")};
}

(async () => {
  media = await navigator.mediaDevices.getUserMedia({audio: true, video: {width: 160, height: 120, frameRate: 10}});
  const calls = [];
  for (let i = 0; i < 4; i++) calls.push(await call(i === 3));
  const remote = calls[0].peer.remoteDescription.sdp;
  const addresses = [...remote.matchAll(/a=candidate:\\S+ \\S+ \\S+ \\S+ (\\S+ \\S+)/g)].map((found) => found[1]);
  await tell({step: "calls", ports: calls.map((one) => one.port), addresses: [...new Set(addresses)]});
  await wait(5000);
  await tell({step: "media"});
  // The network of the client changes now.
  await wait(8000);
  const alive = async (all) => (await Promise.all(all.map((one) => one.ask("who").then((port) => +port === one.port, () => false))));
  await tell({step: "moved", alive: await alive(calls)});
  // One server is about to leave now.
  while (!(await fetch("/drained")).ok) await wait(200);
  const late = [await call(false), await call(false)];
  await tell({step: "drained", alive: await alive(calls), late: late.map((one) => one.port)});
  const ended = await fetch(calls[0].location, {method: "DELETE"});
  const again = await fetch(calls[0].location, {method: "DELETE"});
  await tell({step: "ended", statuses: [ended.status, again.status], location: calls[0].location});
  const iceServers = await relays();
  const relayed = await call(false, {iceServers, iceTransportPolicy: "relay"});
  await tell({step: "relayed", port: relayed.port, urls: iceServers.map((one) => one.urls)});
})().catch((error) => tell({step: "error", error: String(error)}));
</script>"""


class Results(BaseHTTPRequestHandler):
    """Hears from the page."""

    steps: list[dict[str, object]] = []

    def log_message(self, *_: object) -> None:
        pass

    def do_POST(self) -> None:
        self.steps.append(json.loads(self.rfile.read(int(self.headers["content-length"]))))
        self.send_response(204)
        self.end_headers()


class BadNetwork(threading.Thread):
    """Between the browser and the gateway. It loses every tenth packet of media, and can give the
    browser another address, as a home router does."""

    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.inside = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.inside.bind(("127.0.0.1", NETWORK))
        self.outside: dict[tuple[str, int], socket.socket] = {}
        self.media = 0

    def run(self) -> None:
        while True:
            packet, client = self.inside.recvfrom(65536)
            if packet[0] >> 6 == 2 and not 192 <= packet[1] <= 223:
                self.media += 1
                if self.media % 10 == 0:
                    continue
            way = self.outside.get(client)
            if way is None:
                way = self.outside[client] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                way.connect(("127.0.0.1", GATEWAY))
                threading.Thread(target=self.back, args=(way, client), daemon=True).start()
            way.send(packet)

    def back(self, way: socket.socket, client: tuple[str, int]) -> None:
        while self.outside.get(client) is way:
            self.inside.sendto(way.recv(65536), client)

    def move(self) -> None:
        self.outside.clear()


def serve(port: int) -> None:
    """One media server. It sends everything back, and says on a data channel who it is."""
    from aiortc import RTCPeerConnection, RTCSessionDescription

    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True).start()
    peers: dict[str, RTCPeerConnection] = {}
    state = {"drained": False}

    async def answer(sdp: str) -> tuple[str, str]:
        peer = RTCPeerConnection()
        name = str(len(peers) + 1)
        peers[name] = peer
        peer.on("track", lambda track: peer.addTrack(track))
        peer.on("datachannel", lambda channel: channel.on("message", lambda _: channel.send(str(port))))
        await peer.setRemoteDescription(RTCSessionDescription(sdp, "offer"))
        await peer.setLocalDescription(await peer.createAnswer())
        return name, peer.localDescription.sdp

    class Server(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_: object) -> None:
            pass

        def reply(self, status: int, body: bytes = b"", **headers: str) -> None:
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name.replace("_", "-"), value)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/drain":
                state["drained"] = True
            if self.path == "/drained":
                return self.reply(200 if state["drained"] else 404)
            self.reply(200, PAGE.replace("RESULTS", str(RESULTS)).encode(), content_type="text/html")

        def do_OPTIONS(self) -> None:
            self.reply(204)

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["content-length"])).decode()
            is_json = self.path == "/offer"
            offer = json.loads(body)["sdp"] if is_json else body
            assert "a=candidate" not in offer, "the gateway hides where the client is"
            name, sdp = asyncio.run_coroutine_threadsafe(answer(offer), loop).result(20)
            if is_json:
                text = json.dumps({"type": "answer", "sdp": sdp})
                return self.reply(200, text.encode(), content_type="application/json")
            self.reply(201, sdp.encode(), content_type="application/sdp", location=f"/whip/{name}")

        def do_DELETE(self) -> None:
            peer = peers.get(self.path.removeprefix("/whip/"))
            if peer is None:
                return self.reply(404)
            asyncio.run_coroutine_threadsafe(peer.close(), loop).result(20)
            self.reply(200)

    ThreadingHTTPServer(("127.0.0.1", port), Server).serve_forever()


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
    print(f"{'ok   ' if good else 'WRONG'} {what}", flush=True)
    return good


def browse(folder: Path, browser: str) -> subprocess.Popen:
    key = ["openssl", "x509", "-in", folder / "tls/calls.pem", "-pubkey", "-noout"]
    pem = subprocess.run(key, capture_output=True, text=True, check=True).stdout
    lines = [line for line in pem.splitlines() if "-----" not in line]
    digest = hashlib.sha256(base64.b64decode("".join(lines))).digest()
    command = [
        browser,
        "--headless=new",
        "--no-first-run",
        "--no-proxy-server",
        "--use-fake-device-for-media-stream",
        "--use-fake-ui-for-media-stream",
        "--allow-loopback-in-peer-connection",
        "--autoplay-policy=no-user-gesture-required",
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
    while time.monotonic() < start + 90:
        for said in Results.steps:
            if said["step"] in (step, "error"):
                if said["step"] == "error":
                    raise RuntimeError(f"the page failed: {said['error']}")
                return said
        time.sleep(0.05)
    raise RuntimeError(f"the page never came to: {step}")


def status(folder: Path) -> dict[str, object]:
    command = ["curl", "-s", "--unix-socket", folder / "api", "http://localhost/status"]
    text = subprocess.run(command, capture_output=True, check=True, timeout=30).stdout
    return json.loads(text)["webrtc"][0]


def stranger() -> bool:
    """Sends media and a connection check that nobody announced. Whether something came back."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as one:
        one.settimeout(1)
        name = b"some:body"
        head = bytes.fromhex("000100102112a442") + os.urandom(12)
        for packet in (b"\x80\x6f" + bytes(100), head + b"\0\x06\0\x09" + name + bytes(3)):
            one.sendto(packet, ("127.0.0.1", GATEWAY))
        try:
            return bool(one.recv(2000))
        except TimeoutError:
            return False


def show(folder: Path, network: BadNetwork) -> list[bool]:
    said = wait_for("calls")
    ports = said["ports"]
    good = [check(f"four calls went to the servers {ports}", sorted(ports) == [ONE, ONE, OTHER, OTHER])]
    ours = said["addresses"] == [f"127.0.0.1 {NETWORK}"]
    good.append(check(f"the only address that the browser sees is ours: {said['addresses']}", ours))

    wait_for("media")
    seen = status(folder)
    print("\n  CALL              SERVER           TO CLIENT  STREAM      KBIT/S  PACKETS  LOST  JITTER")
    parts = []
    for call in seen["calls"]:
        for way in ("from_client", "to_client"):
            for one in call[way]:
                parts.append((way, one))
                print(
                    f"  {call['id']}  {call['server']}  {call['client_ms']:6.2f} ms  {one['stream']:<10}"
                    f"  {one['bits_per_second'] / 1000:6.0f}  {one['packets']:7}  {one['lost']:4}"
                    f"  {one['jitter_ms'] or 0:.2f} ms {way.replace('_', ' ')}"
                )
    print()
    sums = {way: seen[way] for way in ("from_client", "to_client")}
    share = {way: 100 * one["lost"] / max(1, one["lost"] + one["packets"]) for way, one in sums.items()}
    calm = max(one["jitter_ms"] or 0 for _, one in parts)
    good.append(check(f"the media comes evenly, with a jitter of at most {calm:.1f} ms", 0 < calm < 500))
    text = f"of the media, {share['from_client']:.1f}% got lost from the client, {share['to_client']:.1f}% to it"
    good.append(check(f"every tenth packet is lost on purpose: {text}", 8 < share["from_client"] < 12))
    good.append(check("the other way nothing is lost", share["to_client"] < 1))

    before = dict(seen["dropped"])
    answered = stranger()
    now = dict(status(folder)["dropped"])
    dropped = now["no_check"] > before["no_check"] and now["unknown"] > before["unknown"]
    good.append(check("packets that nobody announced are dropped, without an answer", dropped and not answered))

    network.move()
    said = wait_for("moved")
    good.append(check("the client got another address, and all calls go on", all(said["alive"])))

    path = folder / "gateway.toml"
    path.write_text(path.read_text().replace(f'{ONE}", state = "enabled"', f'{ONE}", state = "drain"'))
    subprocess.run([PROGRAM, "reload", folder / "api"], check=True, stdout=subprocess.DEVNULL)
    for port in (ONE, OTHER):
        subprocess.run(["curl", "-s", "--noproxy", "*", f"http://127.0.0.1:{port}/drain"], check=True, stdout=subprocess.DEVNULL)
    said = wait_for("drained")
    good.append(check(f"server {ONE} is leaving, and its calls go on", all(said["alive"])))
    good.append(check(f"new calls go to the other one: {said['late']}", said["late"] == [OTHER, OTHER]))
    said = wait_for("ended")
    text = f"a call can be ended at its address ({said['statuses'][0]}), and is gone ({said['statuses'][1]})"
    good.append(check(text, said["statuses"] == [200, 404]))
    said = wait_for("relayed")
    relays = status(folder)["relays"]
    good.append(check(f"a client without UDP has a call over TCP, by {said['urls'][0]}", relays >= 1))
    return good


def main() -> int:
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("--serve", type=int, help=argparse.SUPPRESS)
    chosen = options.parse_args()
    if chosen.serve:
        serve(chosen.serve)
        return 0
    browser = find_browser()
    for missing, text in (
        (not PROGRAM.exists(), "Build it first: cargo build --release"),
        (not browser, "This needs Chrome or Chromium."),
        (not importlib.util.find_spec("aiortc"), "This needs aiortc: python3 -m pip install aiortc"),
    ):
        if missing:
            print(text, file=sys.stderr)
            return 1
    ports = map(str, (GATEWAY, ONE, OTHER, NETWORK, RESULTS, PLAIN))
    if subprocess.run([sys.executable, ENGINE / "demos/check_ports.py", *ports]).returncode:
        return 1
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:
        folder = Path(name)
        for arguments in (["create", folder / "tls", "--classic"], ["sign", folder / "tls", "calls", HOST]):
            command = [PROGRAM, "authority", *arguments]
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        (folder / "gateway.toml").write_text(CONFIG.replace("{folder}", name))
        results = ThreadingHTTPServer(("127.0.0.1", RESULTS), Results)
        threading.Thread(target=results.serve_forever, daemon=True).start()
        network = BadNetwork()
        network.start()
        servers = [subprocess.Popen([sys.executable, __file__, "--serve", str(port)]) for port in (ONE, OTHER)]
        time.sleep(2)
        log = folder / "log"
        gateway = subprocess.Popen([PROGRAM, "run", folder / "gateway.toml"], stderr=log.open("wb"))
        good = [False]
        running_browser = None
        try:
            time.sleep(1)
            running_browser = browse(folder, browser)
            good = show(folder, network)
            running_browser.terminate()
            gateway.terminate()
            gateway.wait(40)
            lines = (folder / "calls.log").read_text().splitlines()
            print("\nThe calls in the access log:")
            print("\n".join(lines) + "\n")
            good.append(check("the log has a line for every call", len(lines) == 7))
        except RuntimeError as error:
            check(str(error), False)
        finally:
            for running in filter(None, (running_browser, gateway, *servers)):
                running.terminate()
                running.wait(40)
            if not all(good):
                print(log.read_text())
    print("Passed." if all(good) else "Not passed.")
    return 0 if all(good) else 1


if __name__ == "__main__":
    sys.exit(main())
