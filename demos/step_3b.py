"""Step 3b: certificates that a quantum computer can't fake.

Usage: python3 demos/step_3b.py

Makes two private authorities with `limentin authority`, one with ML-DSA and one with ECDSA. Then
the same host is asked by a client that knows ML-DSA and by an older one. Behind that address the
gateway talks to a second one, and both prove themselves with ML-DSA. At the end the certificate
of the first is revoked, and the second refuses it.

The newer client is Python with OpenSSL 3.5 or later, so not our own code. Without that it is left
out, and the demo says so.
"""

from __future__ import annotations

import http.server
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
WEB, INSIDE, BACKEND = 18473, 18474, 18475
HOST = "shop.test"

CONFIG = """\
[[certificates]]
name = "classic"
certificate = "{folder}/old/shop.pem"
key = "{folder}/old/shop.key"

[[certificates]]
name = "quantum"
certificate = "{folder}/new/shop.pem"
key = "{folder}/new/shop.key"

[[certificates]]
name = "inside"
certificate = "{folder}/new/inside.pem"
key = "{folder}/new/inside.key"

[[listeners]]
address = "127.0.0.1:{web}"
tls = {{ certificates = ["classic", "quantum"] }}

[[listeners]]
address = "127.0.0.1:{inside}"

[listeners.tls]
certificates = ["inside"]
min_version = "1.3"
post_quantum = "required"

[listeners.tls.client_certificates]
authorities = "{folder}/new/authority.pem"
revoked = "{folder}/new/revoked.pem"
post_quantum_certificates = true

[[virtual_servers]]
name = "shop"
listen = "127.0.0.1:{web}"
routes = [{{ path = "/", pool = "inside" }}]

[[virtual_servers]]
name = "inside"
listen = "127.0.0.1:{inside}"
routes = [{{ path = "/", pool = "files" }}]

[[pools]]
name = "inside"
servers = ["127.0.0.1:{inside}"]
passive = {{ failures = 0 }}

[pools.tls]
name = "inside.test"
authorities = "{folder}/new/authority.pem"
certificate = "{folder}/new/gateway.pem"
key = "{folder}/new/gateway.key"
min_version = "1.3"
post_quantum = "required"
post_quantum_certificates = true

[[pools]]
name = "files"
servers = ["127.0.0.1:{backend}"]

[admin]
socket = "{folder}/api"
"""


class Hello(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "5")
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *_: object) -> None:
        pass


def ask(authority: Path, newest: ssl.TLSVersion) -> str:
    """What a client gets that trusts only this authority."""
    context = ssl.create_default_context(cafile=str(authority))
    context.maximum_version = newest
    try:
        with (
            socket.create_connection(("127.0.0.1", WEB), timeout=5) as plain,
            context.wrap_socket(plain, server_hostname=HOST) as stream,
        ):
            stream.sendall(f"GET / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
            answer = b""
            while more := stream.recv(4096):
                answer += more
            return answer.split(b" ")[1].decode()
    except ssl.SSLError as error:
        return f"refused: {error.reason}"


def check(what: str, seen: str, wanted: str) -> bool:
    good = seen.startswith(wanted)
    print(f"{'good ' if good else 'WRONG'} {what}: {seen}")
    return good


def limentin(*command: object) -> str:
    done = subprocess.run([PROGRAM, *command], capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(done.stderr)
    return done.stdout


def run(folder: Path) -> bool:
    new, old = folder / "new", folder / "old"
    limentin("authority", "create", new)
    limentin("authority", "create", old, "--classic")
    for authority in (new, old):
        limentin("authority", "sign", authority, "shop", HOST)
    # Requests keep the host that the client asked for, so this certificate names it too.
    limentin("authority", "sign", new, "inside", "inside.test", HOST)
    limentin("authority", "sign", new, "gateway", "gateway.test")
    config = folder / "gateway.toml"
    config.write_text(CONFIG.format(folder=folder, web=WEB, inside=INSIDE, backend=BACKEND))
    backend = http.server.ThreadingHTTPServer(("127.0.0.1", BACKEND), Hello)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    gateway = subprocess.Popen([PROGRAM, "run", config])
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", WEB)).close()
                break
            except OSError:
                time.sleep(0.05)
        older, newer = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3
        good = check("an older client", ask(old / "authority.pem", older), "200")
        if ssl.OPENSSL_VERSION_INFO >= (3, 5):
            good &= check("a client with ML-DSA", ask(new / "authority.pem", newer), "200")
        else:
            print(f"      left out: {ssl.OPENSSL_VERSION} doesn't know ML-DSA")
        print("\n" + limentin("status", folder / "api"))
        limentin("authority", "revoke", new, "gateway")
        limentin("reload", folder / "api")
        good &= check("after revoking the gateway", ask(old / "authority.pem", older), "502")
        return good
    finally:
        gateway.terminate()
        gateway.wait(20)
        backend.shutdown()


def main() -> int:
    ports = [str(port) for port in (WEB, INSIDE, BACKEND)]
    if subprocess.run([sys.executable, ENGINE / "demos/check_ports.py", *ports]).returncode:
        return 1
    subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=ENGINE, check=True)
    with tempfile.TemporaryDirectory() as folder:
        good = run(Path(folder))
    print("Passed." if good else "Not passed.")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
