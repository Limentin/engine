"""Step 14: the gateway the other way round. cargo and a browser reach the internet through it, but
only the places that are listed, and no name leads them into the network behind it.

Usage: python3 demos/step_14.py
Needs cargo and a way to crates.io. The browser part needs Chrome or Chromium.
"""

from __future__ import annotations

import base64
import glob
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
PROGRAMS, PEOPLE, SITE, SECURE, INSIDE = 18473, 18474, 18475, 18476, 18477
CARGO = ("index.crates.io", "static.crates.io")

# "ann" with the password "secret", as `htpasswd` or `openssl passwd -6` would write it.
HASH = (
    "$6$limentin$D7yec06cEZiPshVbrf7lbiECWs9tILrCJ1EvilX0fXOJE98A"
    "nAjhRem7HWxiyoQBUGJLNpOkS6hHNERhv.b0U0"
)
USERS = f"ann:{HASH}\nbob:{HASH}\n"
CONFIG = """\
[admin]
socket = "{folder}/admin.sock"

[[forward_proxies]]
name = "programs"
listen = "127.0.0.1:18473"
protocols = ["http", "socks5"]
clients = ["127.0.0.1"]
passwords = "{folder}/users"
connections_per_client = 50
{next}
[[forward_proxies.allow]]
to = ["index.crates.io", "static.crates.io"]
users = ["ann"]
[[forward_proxies.allow]]
to = "localhost"
ports = [18475]
private = ["127.0.0.0/8", "::1"]
{direct}
# A name that somebody listed without thinking of where it leads.
[[forward_proxies.allow]]
to = "localhost"
ports = [18477]
{direct}

[[forward_proxies]]
name = "people"
listen = "127.0.0.1:18474"
clients = ["127.0.0.1"]
{next}
[[forward_proxies.allow]]
to = ["localhost", "127.0.0.1"]
ports = [18475, 18476]
private = ["127.0.0.0/8", "::1"]
{direct}
[[forward_proxies.allow]]
to = "*.crates.io"

[[access_logs]]
file = "{folder}/log"
line = "${{virtual_server}} ${{user}} ${{host}}:${{destination.port}} ${{status}} ${{refusal}}"
"""
PAGE = """<!doctype html><title>Out</title><script>
const places = {places};
const tried = Object.entries(places).map(async ([name, place]) => {{
  // Without a tunnel, the "no" of the proxy looks like an answer of the site, unless it has to allow
  // that this page reads it.
  const mode = place.startsWith("http:") ? "cors" : "no-cors";
  try {{ await fetch(place, {{mode, cache: "no-store"}}); return [name, "reached"]; }}
  catch {{ return [name, "refused"]; }}
}});
Promise.all(tried).then((all) => fetch("/result", {{method: "POST", body: JSON.stringify(Object.fromEntries(all))}}));
</script>"""
PLACES = {
    "a listed site with TLS": f"https://localhost:{SECURE}/",
    "a listed site on the internet": "https://index.crates.io/config.json",
    "a site that isn't listed": "https://example.com/",
    "a listed site without TLS": f"http://127.0.0.1:{SITE}/",
    "a port that isn't listed": f"http://localhost:{INSIDE}/",
}


class Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list[str] = []
    results: list[dict[str, str]] = []

    def answer(self, body: str, kind: str = "text/plain") -> None:
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self) -> None:
        self.seen.append(f"{self.server.server_address[1]}{self.path}")
        if self.path == "/page":
            return self.answer(PAGE.format(places=json.dumps(PLACES)), "text/html")
        self.answer("welcome")

    def do_POST(self) -> None:
        self.results.append(json.loads(self.rfile.read(int(self.headers["content-length"]))))
        self.answer("thanks")

    def log_message(self, *_: object) -> None:
        pass


def find_browser() -> str | None:
    names = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser")
    paths = [path for name in names if (path := shutil.which(name))]
    paths += glob.glob("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    paths += glob.glob("/Applications/Chromium.app/Contents/MacOS/Chromium")
    paths += glob.glob("/opt/pw-browsers/chromium")
    return next((path for path in paths if os.path.exists(path)), None)


def clean() -> dict[str, str]:
    """Only our proxies count here."""
    return {name: value for name, value in os.environ.items() if "proxy" not in name.lower()}


def next_proxy() -> tuple[str, str]:
    """If this computer itself only gets out through a proxy, ours asks that one."""
    found = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    parts = urllib.parse.urlsplit(found or "")
    if parts.scheme != "http" or not parts.hostname or parts.username:
        return "", ""
    return f'next = {{ address = "{parts.hostname}:{parts.port or 80}" }}', "direct = true"


class Demo:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.good = True
        (folder / "users").write_text(USERS)
        way, direct = next_proxy()
        config = CONFIG.format(folder=folder, next=way, direct=direct)
        (folder / "limentin.toml").write_text(config)

    def say(self, what: str, got: object, wanted: object) -> None:
        fine = got == wanted
        self.good &= fine
        print(f"{'ok   ' if fine else 'WRONG'} {what}: {got}" + ("" if fine else f", not {wanted}"))

    def connect(self, to: str, user: str | None = "ann") -> str:
        """The start of the answer, and why the proxy refused."""
        with socket.create_connection(("127.0.0.1", PROGRAMS), 10) as stream:
            question = f"CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n"
            if user:
                known = base64.b64encode(f"{user}:secret".encode()).decode()
                question += f"Proxy-Authorization: Basic {known}\r\n"
            stream.sendall(f"{question}\r\n".encode())
            head = stream.makefile("rb")
            lines = [line.decode().strip() for line in iter(head.readline, b"\r\n")]
        errors = [line.partition("error=")[2] for line in lines if line.startswith("proxy-status")]
        return " ".join([lines[0].split()[1], *errors])

    def cargo(self, user: str) -> tuple[bool, str]:
        """Fetches a crate into an empty home, so that nothing is there yet."""
        project = self.folder / f"project-{user}"
        (project / "src").mkdir(parents=True)
        (project / "src/lib.rs").write_text("")
        (project / "Cargo.toml").write_text(
            '[package]\nname = "demo"\nedition = "2024"\n[dependencies]\nitoa = "1"\n[workspace]\n'
        )
        env = clean()
        env["CARGO_HOME"] = str(self.folder / f"cargo-{user}")
        env["CARGO_HTTP_PROXY"] = f"http://{user}:secret@127.0.0.1:{PROGRAMS}"
        env["CARGO_NET_RETRY"] = "0"
        # The other home still has the toolchains of rustup.
        env.setdefault("RUSTUP_HOME", str(Path.home() / ".rustup"))
        cargo = shutil.which("cargo") or str(Path.home() / ".cargo/bin/cargo")
        done = subprocess.run([cargo, "fetch"], cwd=project, env=env, capture_output=True, text=True)
        crates = glob.glob(f"{env['CARGO_HOME']}/registry/cache/*/itoa-*.crate")
        return bool(crates), done.stderr

    def programs(self) -> None:
        print("\nPrograms with a password")
        self.say("without one", self.connect("index.crates.io:443", None), "407 http_request_denied")
        self.say("ann goes to crates.io", self.connect("index.crates.io:443"), "200")
        self.say("ann goes elsewhere", self.connect("example.com:443"), "403 http_request_denied")
        self.say("a listed name that leads inside", self.connect(f"localhost:{INSIDE}"),
                 "403 destination_ip_prohibited")
        self.say("where clouds keep their secrets", self.connect("169.254.169.254:80"),
                 "403 http_request_denied")
        fetched, why = self.cargo("ann")
        self.say("cargo as ann has the crate", fetched, True)
        if not fetched:
            print(why)
        fetched, why = self.cargo("bob")
        self.say("cargo as bob, who has no entry for it", (fetched, "403" in why), (False, True))
        if curl := shutil.which("curl"):
            command = [curl, "-q", "-s", "--socks5-hostname", f"127.0.0.1:{PROGRAMS}",
                       "--proxy-user", "ann:secret", f"http://localhost:{SITE}/socks"]
            done = subprocess.run(command, env=clean(), capture_output=True, text=True)
            self.say("curl over SOCKS5", done.stdout, "welcome")

    def people(self) -> None:
        print("\nA browser")
        browser = find_browser()
        if not browser:
            print("      left out, there is no Chrome or Chromium here")
            return
        command = [
            browser,
            "--headless=new",
            "--no-first-run",
            f"--user-data-dir={self.folder}/profile",
            f"--proxy-server=http://127.0.0.1:{PEOPLE}",
            # Browsers go to this computer without a proxy, and here is the site.
            "--proxy-bypass-list=<-loopback>",
            # The certificate of our own site isn't from a public authority.
            "--ignore-certificate-errors",
            f"http://localhost:{SITE}/page",
        ]
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            command.insert(1, "--no-sandbox")
        log = (self.folder / "browser.log").open("wb")
        running = subprocess.Popen(command, env=clean(), stdout=log, stderr=log)
        start = time.monotonic()
        while not Site.results and time.monotonic() < start + 60:
            time.sleep(0.1)
        running.terminate()
        running.wait()
        got = Site.results[0] if Site.results else {}
        for name in PLACES:
            wanted = "reached" if name.startswith("a listed") else "refused"
            self.say(name, got.get(name), wanted)

    def rest(self) -> None:
        print("\nWhat the gateway knows about it")
        self.say("requests that came to the closed port",
                 [one for one in Site.seen if one.startswith(str(INSIDE))], [])
        status = [PROGRAM, "status", self.folder / "admin.sock"]
        print(subprocess.run(status, capture_output=True, text=True).stdout)


def main() -> int:
    if not PROGRAM.exists():
        print("build it first: cargo build --release")
        return 1
    with tempfile.TemporaryDirectory(prefix="limentin-") as name:
        folder = Path(name)
        authority = [PROGRAM, "authority"]
        quiet = {"check": True, "stdout": subprocess.DEVNULL}
        subprocess.run([*authority, "create", folder / "tls", "--classic"], **quiet)
        subprocess.run([*authority, "sign", folder / "tls", "site", "localhost"], **quiet)
        for port in (SITE, SECURE, INSIDE):
            server = ThreadingHTTPServer(("127.0.0.1", port), Site)
            if port == SECURE:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(folder / "tls/site.pem", folder / "tls/site.key")
                server.socket = context.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
        demo = Demo(folder)
        gateway = subprocess.Popen([PROGRAM, "run", folder / "limentin.toml"])
        try:
            time.sleep(0.5)
            demo.programs()
            demo.people()
            demo.rest()
        finally:
            gateway.terminate()
            gateway.wait()
        print("What it wrote down:")
        print((folder / "log").read_text())
    print("everything as it should be" if demo.good else "something is WRONG")
    return 0 if demo.good else 1


if __name__ == "__main__":
    sys.exit(main())
