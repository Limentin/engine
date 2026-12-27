"""Step 19: two sites on one machine, each with its own gateway that also answers DNS questions.
The servers of one site die, and clients go to the other one as soon as their DNS answer is over.

Usage: python3 demos/step_19.py
Needs the command openssl.
"""

from __future__ import annotations

import base64
import http.client
import json
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
WEB = {"a": 18473, "b": 18477}
DNS = {"a": 18474, "b": 18478}
DNS_WITH_TLS = {"a": 18475, "b": 18479}
SHOP = {"paris": 18481, "montreal": 18482}
OTHER_DNS = 18483
# Addresses from the ranges for examples. On this machine, each stands for the port of a gateway.
PLACES = {"192.0.2.1": ("paris", WEB["a"]), "198.51.100.1": ("montreal", WEB["b"])}
SECONDS = 2
# The servers are checked every second, and a check may take a little.
NOTICED = 1.5

CONFIG = """\
[cluster]
secret_file = "{folder}/secret"
silence_seconds = 1
members = [
  {{ name = "a", address = "127.0.0.1:18476", values = {{ web = "127.0.0.1:18473", dns = "127.0.0.1:18474", tls = "127.0.0.1:18475", shop = "127.0.0.1:18481" }} }},
  {{ name = "b", address = "127.0.0.1:18480", values = {{ web = "127.0.0.1:18477", dns = "127.0.0.1:18478", tls = "127.0.0.1:18479", shop = "127.0.0.1:18482" }} }},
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

[[listeners]]
address = "${{gateway.tls}}"
tls = {{ certificates = ["shop"] }}

[[sites]]
name = "paris"
addresses = ["192.0.2.1"]
gateways = ["a"]
pools = ["shop"]

[[sites]]
name = "montreal"
addresses = ["198.51.100.1"]
gateways = ["b"]
pools = ["shop"]

[[dns_zones]]
name = "example.com"
name_servers = ["ns1.example.com", "ns2.example.com"]
records = '''
ns1  A   192.0.2.1
ns2  A   198.51.100.1
@    MX  10 mail.example.net.
'''
names = [
  {{ name = "shop", seconds = {seconds}, https = ["h3", "h2"], sites = [
    {{ site = "paris", when = 'dns.client in ["10.33.0.0/16"]' }},
    {{ site = "montreal", when = 'dns.client in ["10.1.0.0/16"]' }},
    {{ site = "paris", weight = 3 }},
    "montreal",
  ] }},
]

[[dns]]
name = "names"
listen = ["${{gateway.dns}}", "${{gateway.tls}}"]
zones = ["example.com"]
pool = "other-dns"
rules = [
  {{ when = 'dns.name ends_with ".blocked.example"', answer = {{ text = "NXDOMAIN" }} }},
]

[[virtual_servers]]
name = "shop"
listen = "${{gateway.web}}"
routes = [
  {{ path = "/", pool = "shop" }},
  {{ path = "/dns-query", dns = "names" }},
]

[[pools]]
name = "shop"
servers = ["${{gateway.shop}}"]
health = {{ path = "/", interval_seconds = 1, timeout_seconds = 1, rise = 1, fall = 1 }}

[[pools]]
name = "other-dns"
servers = ["127.0.0.1:18483"]
"""

A, NS, MX, AAAA, OPT, HTTPS = 1, 2, 15, 28, 41, 65


def written(name: str) -> bytes:
    labels = [label.encode() for label in name.strip(".").split(".") if label]
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\0"


def question(name: str, kind: int = A, network: str | None = None) -> bytes:
    """A question, for somebody in `network` if a resolver asks it (EDNS client subnet)."""
    option = b""
    if network:
        option = struct.pack("!HHHBB", 8, 7, 1, 24, 0) + socket.inet_aton(network)[:3]
    extended = b"\0" + struct.pack("!HHIH", OPT, 1232, 0, len(option)) + option
    head = struct.pack("!HHHHHH", secrets.randbelow(65536), 0x0100, 1, 0, 0, 1)
    return head + written(name) + struct.pack("!HH", kind, 1) + extended


def skip_name(message: bytes, at: int) -> int:
    while message[at] and message[at] < 192:
        at += message[at] + 1
    return at + (2 if message[at] else 1)


class Answer:
    def __init__(self, message: bytes) -> None:
        flags, questions, *counts = struct.unpack("!HHHHH", message[2:12])
        self.code, self.is_cut = flags & 15, bool(flags & 0x0200)
        self.is_ours = bool(flags & 0x0400)
        at = 12
        for _ in range(questions):
            at = skip_name(message, at) + 4
        self.lines: list[tuple[int, int, bytes]] = []
        for _ in range(counts[0]):
            at = skip_name(message, at)
            kind, _, seconds, length = struct.unpack("!HHIH", message[at : at + 10])
            self.lines.append((kind, seconds, message[at + 10 : at + 10 + length]))
            at += 10 + length

    @property
    def addresses(self) -> list[str]:
        return [socket.inet_ntoa(data) for kind, _, data in self.lines if kind == A]


def ask(gateway: str, *words: object, **more: object) -> Answer:
    """Asks over UDP."""
    asked = question(*words, **more)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(5)
        udp.connect(("127.0.0.1", DNS[gateway]))
        udp.send(asked)
        answer = udp.recv(4096)
    assert answer[:2] == asked[:2]
    return Answer(answer)


def trust() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    return context


def ask_in_order(stream: socket.socket, asked: list[bytes]) -> list[Answer]:
    """Asks several questions over one connection. The answers may come in any order."""
    stream.settimeout(5)
    stream.sendall(b"".join(struct.pack("!H", len(one)) + one for one in asked))
    reader, found = stream.makefile("rb"), {}
    for _ in asked:
        answer = reader.read(int.from_bytes(reader.read(2), "big"))
        found[answer[:2]] = Answer(answer)
    return [found[one[:2]] for one in asked]


def ask_over_https(gateway: str, asked: bytes, method: str) -> tuple[Answer, str]:
    context = trust()
    connection = http.client.HTTPSConnection("127.0.0.1", WEB[gateway], timeout=5, context=context)
    if method == "GET":
        text = base64.urlsafe_b64encode(asked).decode().rstrip("=")
        connection.request("GET", f"/dns-query?dns={text}")
    else:
        kind = {"Content-Type": "application/dns-message"}
        connection.request("POST", "/dns-query", asked, kind)
    answer = connection.getresponse()
    body = answer.read()
    assert answer.status == 200, body
    return Answer(body), answer.headers["Cache-Control"]


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *_: object) -> None:
        """The gateway that is killed doesn't say goodbye to its servers either."""


class Shop(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_: object) -> None:
        pass


class OtherDns(threading.Thread):
    """Another DNS server. It knows every name, and counts who asks."""

    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", OTHER_DNS))
        self.asked = 0

    def run(self) -> None:
        while True:
            try:
                message, client = self.socket.recvfrom(4096)
            except OSError:
                return
            if not message:
                return
            self.asked += 1
            time.sleep(0.05)
            end = skip_name(message, 12) + 4
            head = message[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
            line = b"\xc0\x0c" + struct.pack("!HHIH", A, 1, 1, 4) + socket.inet_aton("203.0.113.7")
            self.socket.sendto(head + message[12:end] + line, client)

    def stop(self) -> None:
        # A thread that waits in `recvfrom` keeps the port.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.sendto(b"", ("127.0.0.1", OTHER_DNS))
        self.join(5)
        self.socket.close()


class Visitor(threading.Thread):
    """Visits the shop again and again, and keeps each DNS answer as long as it may."""

    def __init__(self, number: int, stop: threading.Event) -> None:
        super().__init__(daemon=True)
        self.network, self.stop = f"10.200.{number}.0", stop
        self.visits: list[tuple[float, str, bool]] = []

    def run(self) -> None:
        context, address, until = trust(), "", 0.0
        while not self.stop.is_set():
            if time.monotonic() >= until:
                # Both gateways are name servers. When one is gone, the other one is asked.
                for gateway in ("a", "b"):
                    try:
                        answer = ask(gateway, "shop.example.com", network=self.network)
                    except OSError:
                        continue
                    address = answer.addresses[0]
                    until = time.monotonic() + answer.lines[0][1]
                    break
            place, port = PLACES[address]
            try:
                web = http.client.HTTPSConnection("127.0.0.1", port, timeout=2, context=context)
                web.request("GET", "/")
                is_good = web.getresponse().status == 200
                web.close()
            except (OSError, http.client.HTTPException):
                is_good = False
            self.visits.append((time.monotonic(), place, is_good))
            time.sleep(0.1)


class Local(http.client.HTTPConnection):
    """The config API of a gateway, by its socket."""

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(self.host)


def status(folder: Path, gateway: str) -> dict[str, object]:
    connection = Local(str(folder / f"{gateway}.api"))
    connection.request("GET", "/status", headers={"Host": "limentin"})
    return json.loads(connection.getresponse().read())


def sites(folder: Path, gateway: str) -> dict[str, str]:
    return {one["name"]: one["state"] for one in status(folder, gateway)["sites"]}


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


def ways(folder: Path) -> None:
    print("One question in five ways, to both gateways")
    for gateway in ("a", "b"):
        for network, place in (("10.33.7.0", "paris"), ("10.1.7.0", "montreal")):
            asked = question("shop.example.com", A, network)
            found = [ask(gateway, "shop.example.com", A, network)]
            address = ("127.0.0.1", DNS[gateway])
            with socket.create_connection(address, timeout=5) as tcp:
                found += ask_in_order(tcp, [asked])
            address = ("127.0.0.1", DNS_WITH_TLS[gateway])
            with trust().wrap_socket(socket.create_connection(address, timeout=5)) as tls:
                found += ask_in_order(tls, [asked])
            for method in ("GET", "POST"):
                answer, kept = ask_over_https(gateway, asked, method)
                assert kept == f"max-age={SECONDS}", kept
                found.append(answer)
            places = [PLACES[address][0] for one in found for address in one.addresses]
            print(f"  {gateway}, for a client in {network}/24: {places}")
            assert places == [place] * 5
            assert all(one.is_ours and one.code == 0 for one in found)

    spread = Counter()
    for number in range(400):
        network = f"10.{100 + number // 250}.{number % 250}.0"
        spread[PLACES[ask("a", "shop.example.com", network=network).addresses[0]][0]] += 1
    print(f"  400 networks elsewhere, with weights 3 and 1: {dict(spread)}")
    assert 260 <= spread["paris"] <= 340

    (kind, _, data), *_ = ask("a", "shop.example.com", HTTPS).lines
    print(f"  the HTTPS record says h3: {b'h3' in data}")
    assert kind == HTTPS and b"\x02h3\x02h2" in data
    assert ask("a", "example.com", MX).lines[0][0] == MX
    assert ask("a", "nothing.example.com").code == 3
    assert ask("a", "www.blocked.example").code == 3
    assert ask("a", "example.com", 252).code == 5, "nobody gets a copy of the zone"


def others(other: OtherDns) -> None:
    print("\nNames that another DNS server knows")
    begin = time.monotonic()
    with socket.create_connection(("127.0.0.1", DNS["a"]), timeout=5) as tcp:
        asked = [question("www.example.net") for _ in range(50)]
        answers = ask_in_order(tcp, asked)
    took = (time.monotonic() - begin) * 1000
    assert all(one.addresses == ["203.0.113.7"] for one in answers)
    print(f"  50 questions at once: {other.asked} to the server, all answered in {took:.0f} ms")
    assert other.asked == 1
    other.stop()
    time.sleep(1.2)
    begin = time.monotonic()
    answer = ask("a", "www.example.net")
    took = (time.monotonic() - begin) * 1000
    print(f"  the server is gone and the answer is over: the old one after {took:.0f} ms")
    assert answer.addresses == ["203.0.113.7"]
    assert ask("a", "new.example.net").code == 2


def demo(folder: Path) -> None:
    run = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
    run += ["-nodes", "-subj", "/CN=shop", "-days", "2"]
    run += ["-keyout", folder / "key.pem", "-out", folder / "cert.pem"]
    subprocess.run(run, check=True, capture_output=True)
    (folder / "secret").write_text("not a real secret, but long enough\n")
    shops = {}
    for place, port in SHOP.items():
        shops[place] = Server(("127.0.0.1", port), Shop)
        shops[place].daemon_threads = True
        threading.Thread(target=shops[place].serve_forever, daemon=True).start()
    other = OtherDns()
    other.start()
    running: dict[str, subprocess.Popen[bytes]] = {}
    logs = (folder / "log").open("wb")
    stop = threading.Event()
    try:
        for gateway in ("a", "b"):
            file = folder / f"{gateway}.toml"
            file.write_text(CONFIG.format(folder=folder, seconds=SECONDS))
            command = [PROGRAM, "run", file, "--name", gateway]
            running[gateway] = subprocess.Popen(command, stdout=logs, stderr=logs)
        both = {"paris": "up", "montreal": "up"}
        for gateway in ("a", "b"):
            wait_until("both sites are up", lambda: sites(folder, gateway) == both)
        ways(folder)
        others(other)

        print("\n24 visitors, who keep a DNS answer for 2 seconds")
        visitors = [Visitor(number, stop) for number in range(24)]
        for one in visitors:
            one.start()
        time.sleep(3)
        before = Counter(place for one in visitors for _, place, _ in one.visits)
        print(f"  visits: {dict(before)}")
        assert before["paris"] and before["montreal"]
        assert all(is_good for one in visitors for _, _, is_good in one.visits)

        died = time.monotonic()
        shops["paris"].shutdown()
        shops["paris"].server_close()
        print("  the shop in Paris is gone")
        took = wait_until("b knows it", lambda: sites(folder, "b")["paris"] == "down")
        print(f"  the gateway in Montreal knows it after {took:.1f} s")
        time.sleep(NOTICED + SECONDS + 1.5)
        late = [when - died for one in visitors for when, place, _ in one.visits
                if when > died and place == "paris"]
        print(f"  the last visit to Paris: {max(late):.1f} s after that")
        assert max(late) < NOTICED + SECONDS + 0.5
        near = ask("b", "shop.example.com", network="10.33.7.0").addresses
        print(f"  a client near Paris is sent to {PLACES[near[0]][0]}")
        assert PLACES[near[0]][0] == "montreal"

        print("\nThe shop in Paris is back")
        shops["paris"] = Server(("127.0.0.1", SHOP["paris"]), Shop)
        threading.Thread(target=shops["paris"].serve_forever, daemon=True).start()
        wait_until("b knows it", lambda: sites(folder, "b") == both)
        time.sleep(SECONDS + 1)
        begun = time.monotonic()
        time.sleep(1)
        places = Counter(place for one in visitors for when, place, _ in one.visits if when > begun)
        print(f"  visits: {dict(places)}")
        assert places["paris"]

        running["a"].send_signal(signal.SIGKILL)
        running.pop("a").wait()
        died = time.monotonic()
        print("\nThe whole gateway in Paris is killed, its DNS too")
        took = wait_until("b knows it", lambda: sites(folder, "b")["paris"] == "down")
        print(f"  the gateway in Montreal knows it after {took:.1f} s")
        time.sleep(SECONDS + 2)
        late = [when - died for one in visitors for when, place, _ in one.visits
                if when > died and place == "paris"]
        print(f"  the last visit to Paris: {max(late):.1f} s after that")
        assert max(late) < took + SECONDS + 1
        print("\nPassed.")
    except BaseException:
        logs.flush()
        print((folder / "log").read_text()[-3000:])
        raise
    finally:
        stop.set()
        for one in running.values():
            one.terminate()
        for one in running.values():
            one.wait(20)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="limentin-") as name:
        demo(Path(name))


if __name__ == "__main__":
    main()
