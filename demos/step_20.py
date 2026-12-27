"""Step 20: a site with PHP moves from NGINX to Limentin. Its nginx.conf is imported, both get the
requests of yesterday's log, and a mistake that somebody makes in the new config is found.

Usage: python3 demos/step_20.py
Where there is no `nginx`, a second gateway with the same config takes its place. The scripts are
in Python and are asked over FastCGI, as PHP would be.
"""

from __future__ import annotations

import http.client
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
OLD, NEW, API = 18473, 18474, 18475

NGINX = """\
worker_processes 1;
error_log {folder}/error.log;
pid {folder}/nginx.pid;
events {{ worker_connections 512; }}
http {{
  types {{ text/html html; text/css css; application/javascript js; image/png png; }}
  default_type application/octet-stream;
  client_body_temp_path {folder}/b; proxy_temp_path {folder}/p; fastcgi_temp_path {folder}/f;
  uwsgi_temp_path {folder}/u; scgi_temp_path {folder}/s;
  access_log {folder}/access.log combined;
  map $http_user_agent $is_old {{ default 0; ~MSIE 1; }}
  upstream shop_api {{ least_conn; server 127.0.0.1:{api} max_fails=3; keepalive 16; }}
  include {folder}/sites/*.conf;
}}
"""

SITE = """\
server {
  listen 127.0.0.1:OLD;
  server_name shop.test;
  root FOLDER/public;
  index index.php;
  add_header X-Content-Type-Options nosniff;
  error_page 404 /404.html;

  location / { try_files $uri /index.php$is_args$args; }
  location ~ ^/index\\.php(/|$) {
    fastcgi_pass unix:FOLDER/scripts.sock;
    include FOLDER/scripts.conf;
    internal;
  }
  location ~ \\.php$ { return 404; }
  location ~ /\\.(?!well-known) { deny all; }
  location ~* \\.(css|js|png)$ { expires 30d; access_log off; }
  location /bills/ { internal; alias FOLDER/bills/; }

  location /api/ {
    proxy_pass http://shop_api/;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
  }
  location /old/ { rewrite ^/old/(\\d+)$ /product/$1 permanent; return 410; }
  if ($is_old) { return 403; }
}
"""

SCRIPTS = """\
fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
fastcgi_param SCRIPT_NAME $fastcgi_script_name;
fastcgi_param QUERY_STRING $query_string;
fastcgi_param REQUEST_METHOD $request_method;
fastcgi_param REQUEST_URI $request_uri;
fastcgi_param REMOTE_ADDR $remote_addr;
"""

FILES = {
    "public/index.php": "<?php the source, which nobody may see",
    "public/setup.php": "<?php another one",
    "public/404.html": "<h1>We don't have that</h1>\n",
    "public/shop.css": "body { color: teal }\n",
    "public/logo.png": "a picture\n",
    "public/.env": "password=secret\n",
    "bills/7.txt": "Bill 7 for Kim: 12 euros\n",
}

# What clients want, and how often.
YESTERDAY = [
    *[("GET", f"/product/{number}", "") for number in range(1, 25)],
    *[("GET", path, "") for path in ("/", "/shop.css", "/logo.png", "/none.css", "/?page=2")],
    *[("GET", path, "") for path in ("/old/12", "/old/x", "/.env", "/.well-known/x", "/setup.php")],
    *[("GET", path, "") for path in ("/index.php", "/bill?number=7", "/bill?number=8", "/bills/7.txt")],
    *[("GET", f"/api/stock/{number}", "") for number in range(1, 9)],
    ("GET", "/", "MSIE 6.0"),
    ("HEAD", "/product/3", ""),
    ("POST", "/basket", ""),
]


class Scripts(socketserver.StreamRequestHandler):
    """A server for scripts that speaks FastCGI, with one script in it."""

    def handle(self) -> None:
        while request := self.read_request():
            params, body = request
            text = self.answer(params, body).encode()
            parts = [self.record(6, text), self.record(6, b""), self.record(3, bytes(8))]
            self.wfile.write(b"".join(parts))
            if not self.keep:
                return

    def read_request(self) -> tuple[dict[str, str], bytes] | None:
        parts = {4: b"", 5: b""}
        while True:
            head = self.rfile.read(8)
            if len(head) < 8:
                return None
            _, kind, self.number, length, padding, _ = struct.unpack(">BBHHBB", head)
            content = self.rfile.read(length + padding)[:length]
            if kind == 1:
                self.keep = bool(content[2] & 1)
            elif kind == 5 and not content:
                return dict(self.pairs(parts[4])), parts[5]
            elif kind in parts:
                parts[kind] += content

    @staticmethod
    def pairs(data: bytes) -> list[tuple[str, str]]:
        found, at = [], 0
        while at < len(data):
            lengths = []
            for _ in range(2):
                size = 4 if data[at] > 127 else 1
                lengths.append(int.from_bytes(data[at : at + size], "big") & 0x7FFFFFFF)
                at += size
            name, value = data[at : at + lengths[0]], data[at + lengths[0] : at + sum(lengths)]
            found.append((name.decode(), value.decode()))
            at += sum(lengths)
        return found

    def record(self, kind: int, content: bytes) -> bytes:
        return struct.pack(">BBHHBB", 1, kind, self.number, len(content), 0, 0) + content

    @staticmethod
    def answer(params: dict[str, str], body: bytes) -> str:
        assert params["SCRIPT_FILENAME"].endswith("/public/index.php"), params["SCRIPT_FILENAME"]
        path, _, query = params["REQUEST_URI"].partition("?")
        head = "Content-Type: text/html; charset=utf-8\r\n"
        if path == "/bill":
            # The script knows who may have it, and leaves the file to the gateway.
            number = query.removeprefix("number=")
            return f"Content-Type: text/plain\r\nX-Accel-Redirect: /bills/{number}.txt\r\n\r\n"
        said = f"<p>{params['REQUEST_METHOD']} {path} {params['QUERY_STRING']} {body.decode()}</p>\n"
        return f"{head}Set-Cookie: visit={time.time_ns()}; Path=/; HttpOnly\r\n\r\n{said}"


class ScriptServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 100

    def handle_error(self, *_: object) -> None:
        """A gateway that has heard enough hangs up."""


class Api(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        while line := self.rfile.readline().decode():
            headers = http.client.parse_headers(self.rfile)
            said = f"{line.split()[1]} for {headers['x-real-ip']} at {headers['host']}\n".encode()
            head = f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(said)}\r\n\r\n"
            self.wfile.write(head.encode() + said)


class ApiServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, *_: object) -> None:
        """The same."""


def ask(port: int, method: str, path: str, agent: str = "") -> tuple[int, str]:
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    client.request(method, path, headers={"host": "shop.test", "user-agent": agent or "demo"})
    answer = client.getresponse()
    said = answer.status, answer.read().decode()
    client.close()
    return said


def wait_for(port: int) -> None:
    for _ in range(100):
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    sys.exit(f"nobody listens on {port}")


def limentin(*words: object) -> subprocess.CompletedProcess[str]:
    run = [str(PROGRAM), *map(str, words)]
    return subprocess.run(run, capture_output=True, text=True, check=False)


def show(text: str) -> None:
    print("\n".join(f"  {line}" if line else "" for line in text.strip().splitlines()))


def demo(folder: Path) -> None:
    # NGINX gives up its rights, and has to find its files afterwards.
    folder.chmod(0o755)
    for name, text in FILES.items():
        (folder / name).parent.mkdir(exist_ok=True)
        (folder / name).write_text(text)
    (folder / "sites").mkdir()
    (folder / "nginx.conf").write_text(NGINX.format(folder=folder, api=API))
    (folder / "scripts.conf").write_text(SCRIPTS)
    site = SITE.replace("FOLDER", str(folder)).replace("OLD", str(OLD))
    (folder / "sites/shop.conf").write_text(site)
    scripts = ScriptServer(str(folder / "scripts.sock"), Scripts)
    (folder / "scripts.sock").chmod(0o666)
    for server in (scripts, ApiServer(("127.0.0.1", API), Api)):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    log = (folder / "log").open("wb")
    running = []

    def start(*words: object) -> None:
        running.append(subprocess.Popen([*map(str, words)], stdout=log, stderr=log))

    try:
        has_nginx = shutil.which("nginx") is not None
        if has_nginx:
            print("NGINX runs the shop")
            start("nginx", "-c", folder / "nginx.conf", "-g", "daemon off;")
        else:
            print("There is no nginx here, so a gateway with the imported config takes its place")
            limentin("import", folder / "nginx.conf", folder / "old.toml").check_returncode()
            start(PROGRAM, "run", folder / "old.toml")
        wait_for(OLD)
        for method, path, agent in YESTERDAY:
            ask(OLD, method, path, agent)
        access = folder / "access.log"
        while len(access.read_text().splitlines()) < len(YESTERDAY) - 3:
            time.sleep(0.05)
        yesterday = folder / "yesterday.log"
        yesterday.write_text(access.read_text())
        print(f"  its log has {len(yesterday.read_text().splitlines())} requests")

        print("\nIts config is imported")
        config = folder / "limentin.toml"
        done = limentin("import", folder / "nginx.conf", config, "--port", f"{OLD}={NEW}")
        show(done.stdout.replace(f"{folder}/", ""))
        assert done.returncode == 0, done.stderr
        assert " 0 with a difference, 0 not translated" in done.stdout
        start(PROGRAM, "run", config)
        wait_for(NEW)

        print("\nThe new one is asked by hand")
        for method, path, agent, status, text in (
            ("GET", "/product/7?a=1", "", 200, "GET /product/7 a=1"),
            ("POST", "/basket", "", 200, "POST /basket"),
            ("GET", "/bill?number=7", "", 200, "12 euros"),
            ("GET", "/bills/7.txt", "", 404, "We don't have that"),
            ("GET", "/index.php", "", 404, "We don't have that"),
            ("GET", "/.env", "", 403, ""),
            ("GET", "/api/stock/3", "", 200, "/stock/3 for 127.0.0.1 at shop.test"),
            ("GET", "/", "MSIE 6.0", 403, ""),
        ):
            got = ask(NEW, method, path, agent)
            print(f"  {method} {path}: {got[0]}")
            assert got[0] == status and text in got[1], got
            assert "the source" not in got[1] and "secret" not in got[1], got

        print("\nBoth get the requests of the log")
        old, new = (f"http://127.0.0.1:{port}" for port in (OLD, NEW))
        done = limentin("compare", old, new, yesterday, "--host", "shop.test")
        show(done.stdout)
        assert done.returncode == 0, done.stderr
        assert " 0 different" in done.stdout

        print("\nSomebody loses two lines of the new config, and nobody notices")
        text = config.read_text()
        lines = [line for line in text.splitlines() if line != "internal = true"]
        assert len(lines) == len(text.splitlines()) - 2
        broken = folder / "broken.toml"
        broken.write_text("\n".join(lines).replace(f":{NEW}", f":{NEW + 2}"))
        assert limentin("check", broken).returncode == 0
        start(PROGRAM, "run", broken)
        wait_for(NEW + 2)
        new = f"http://127.0.0.1:{NEW + 2}"
        done = limentin("compare", old, new, yesterday, "--host", "shop.test")
        found = done.stdout[done.stdout.index("status 404, now 200") :]
        show(found)
        assert done.returncode == 1
        assert "GET /bills/7.txt" in found and "GET /index.php" in found
        print("\nPassed.")
    except BaseException:
        log.flush()
        print((folder / "log").read_text()[-3000:])
        raise
    finally:
        for one in running:
            one.terminate()
        for one in running:
            one.wait(20)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="limentin-") as name:
        demo(Path(name))


if __name__ == "__main__":
    main()
