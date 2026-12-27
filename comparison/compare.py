"""Asks NGINX and Limentin the same things and compares what the client and the backend see.

Usage: python3 comparison/compare.py [--record] [--program PATH]

`nginx.conf` is a typical site, `limentin.toml` is the same site translated by hand, and
`requests.txt` has the requests. The same is done with what `limentin import` makes of `nginx.conf`.
What NGINX answered is kept in `answers.json`, so that the check also runs where there is no NGINX.
`--record` asks a real one again, `nginx` in the PATH.

Differences that we want are in WANTED, each with its reason. Everything else is a mistake.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROGRAM = HERE.parent / "target/release/limentin"
PORT, BACKEND, API = 18473, 18474, 18475
# Of `secret`, for `ann`.
PASSWORDS = "ann:$5$limentin$xTFPqX8twwR0pXDBswNSwiXw/wq3OgzZWvqxaqp3HmA\n"
# Set by the gateways themselves, or different at every request.
OWN = {"date", "server", "connection", "keep-alive", "content-length", "transfer-encoding"}
SEEN = ("host", "x-real-ip", "x-forwarded-proto", "x-device", "x-office", "x-user", "x-secret",
        "authorization", "cookie", "content-type", "range", "if-none-match", "user-agent")

# What ours may say in addition.
MORE = {"accept-ranges", "age", "allow"}

HIDES = "ours doesn't tell that there is a folder which it doesn't show"
WANTED = {
    "GET /site/empty": HIDES,
    "GET /site/empty/": HIDES,
    "GET /site/..%2fpasswords": "a path that some backends read as the way out is refused",
    "GET /site/notes.txt [Range: bytes=99-]": "ours also says how new the file is",
    "GET /site/notes.txt [If-Unmodified-Since: Tue, 14 Nov 2023 22:13:19 GMT]": "the same",
    "GET /kept/a [Range: bytes=2-5]": "ours also has parts of answers whose backend doesn't offer them",
    "GET /kept/a [User-Agent: Googlebot]": "a header that rules set for the backend is part of the key. "
    "NGINX gives everybody the page that was made for the first one",
    "GET /a//b/./c/../d": "a path with . or .. in it is refused, because backends read it in "
    "different ways. No browser sends one",
    "GET / [Host: SHOP.test]": "the backend gets the host as the client wrote it",
    "GET /login [X-Forwarded-For: 10.5.0.1]": "ours also says when to try again",
    "GET /x [Connection: X-Secret] [X-Secret: 1]": "a header that the client names in Connection "
    "ends at the gateway, as RFC 9110 says",
}


def answer(method: str, target: str, headers: dict[str, str], body: bytes, name: str) -> bytes:
    """What the backend says. Its body tells what it got."""
    path = target.split("?")[0]
    status, more, content = 200, {}, None
    if "/status/" in path:
        status = int(path.split("/status/")[1][:3])
    if path == "/redirect":
        status, more = 302, {"Location": f"http://127.0.0.1:{BACKEND}/next?x=1"}
    elif path == "/redirect-away":
        status, more = 302, {"Location": "https://elsewhere.test/"}
    elif path == "/cookie":
        more = {"Set-Cookie": "a=b; Path=/", "X-Powered-By": "PHP"}
    elif path == "/who":
        cookie = headers.get("cookie", "")
        status = 200 if cookie == "session=ann" else 403 if "banned" in cookie else 401
        more = {"X-User": "ann"} if status == 200 else {}
    elif path == "/cached.json":
        more = {"ETag": '"v1"'}
        if headers.get("if-none-match") == '"v1"':
            status = 304
        else:
            content = b'{"a": 1}' * 100
    elif path == "/range.bin":
        status, content = 206, b"2345"
        more = {"Content-Range": "bytes 2-5/10", "Accept-Ranges": "bytes"}
    elif path == "/small.json":
        content = b"{}"
    elif path.endswith(("/big.json", "/big.css")):
        content = b'{"a": 1}' * 100
    if content is None:
        seen = {key: headers[key] for key in SEEN if headers.get(key)}
        content = json.dumps([name, method, target, seen, len(body)]).encode()
    types = {"json": "application/json", "css": "text/css", "png": "image/png"}
    more["Content-Type"] = types.get(path.rsplit(".")[-1], "text/plain")
    head = f"HTTP/1.1 {status} Any\r\n" + "".join(f"{k}: {v}\r\n" for k, v in more.items())
    if status in (204, 304):
        return f"{head}\r\n".encode()
    head += f"Content-Length: {len(content)}\r\n\r\n"
    return head.encode() + (b"" if method == "HEAD" else content)


def read(stream, is_answer_to: str = "") -> tuple[str, list[tuple[str, str]], bytes] | None:
    """One message: its first line, its headers and its body."""
    first = stream.readline().decode("latin-1").strip()
    if not first:
        return None
    headers = []
    while line := stream.readline().decode("latin-1").strip():
        key, _, value = line.partition(":")
        headers.append((key.lower(), value.strip()))
    known = dict(headers)
    if is_answer_to == "HEAD" or first.split()[1] in ("101", "204", "304"):
        return first, headers, b""
    if known.get("transfer-encoding") == "chunked":
        body = b""
        while size := int(stream.readline(), 16):
            body += stream.read(size)
            stream.readline()
        stream.readline()
        return first, headers, body
    return first, headers, stream.read(int(known.get("content-length", 0)))


def serve(port: int, name: str) -> None:
    listener = socket.create_server(("127.0.0.1", port))

    def one(connection: socket.socket) -> None:
        with connection, connection.makefile("rb") as stream:
            while message := read(stream):
                method, target, _ = message[0].split(" ")
                headers = dict(message[1])
                if headers.get("upgrade") == "websocket":
                    connection.sendall(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                        b"Connection: Upgrade\r\n"
                        b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
                    )
                    return
                connection.sendall(answer(method, target, headers, message[2], name))

    def accept() -> None:
        while True:
            threading.Thread(target=one, args=(listener.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


def requests() -> list[tuple[str, dict[str, str], bytes]]:
    text = "\n".join(
        line for line in (HERE / "requests.txt").read_text().split("\n") if line[:1] != "#"
    )
    found = []
    for block in filter(None, (block.strip() for block in text.split("\n\n"))):
        first, *lines = block.split("\n")
        headers, body = {"Host": "shop.test"}, b""
        for line in lines:
            key, _, value = line.partition(": ")
            if key == "body":
                letter, _, count = value.partition("*")
                body = (letter * int(count) if count else value).encode()
            else:
                headers[key] = value
        found.append((first, headers, body))
    return found


def ask(first: str, headers: dict[str, str], body: bytes) -> dict:
    """What a client gets, without what may differ."""
    headers = dict(headers)
    if headers.get("Transfer-Encoding"):
        body = b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)
    elif body:
        headers["Content-Length"] = str(len(body))
    lines = "".join(f"{key}: {value}\r\n" for key, value in headers.items())
    with socket.create_connection(("127.0.0.1", PORT), timeout=10) as connection:
        connection.sendall(f"{first} HTTP/1.1\r\n{lines}\r\n".encode() + body)
        with connection.makefile("rb") as stream:
            message = read(stream, first.split(" ")[0])
    if message is None:
        return {"status": 0}
    status, got, content = int(message[0].split(" ")[1]), message[1], message[2]
    seen = sorted([key, value] for key, value in got if key not in OWN)
    if ["content-encoding", "gzip"] in seen:
        content = gzip.decompress(content)
    text = content.decode("utf-8", "replace")
    return {"status": status, "headers": seen, "body": text}


def run(command: list[str], folder: Path) -> list[dict]:
    with open(folder / "output", "w") as output:
        process = subprocess.Popen(command, stdout=output, stderr=output)
    try:
        for _ in range(100):
            time.sleep(0.05)
            with socket.socket() as probe:
                if process.poll() is None and probe.connect_ex(("127.0.0.1", PORT)) == 0:
                    break
        else:
            sys.exit(f"{command[0]} doesn't start:\n{(folder / 'output').read_text()}")
        return [ask(*request) for request in requests()]
    finally:
        process.terminate()
        process.wait(20)


def fill(name: str, folder: Path) -> str:
    text = (HERE / name).read_text()
    values = {"port": PORT, "backend": BACKEND, "api": API, "folder": folder}
    for key, value in values.items():
        text = text.replace(f"{{{key}}}", str(value))
    path = folder / name
    path.write_text(text)
    return str(path)


def name_of(first: str, headers: dict[str, str], body: bytes) -> str:
    own = [f"[{key}: {value}]" for key, value in headers.items() if value != "shop.test"]
    return " ".join([first, *own, *([f"[{len(body)} bytes]"] if body else [])])


def is_from_nginx(text: str) -> bool:
    return "<hr><center>nginx" in text


def differences(nginx: dict, ours: dict) -> list[str]:
    found = []
    if nginx["status"] != ours["status"]:
        found.append(f"status {nginx['status']}, ours {ours['status']}")
    # The pages for its own errors say "nginx". Ours are one line of text.
    own_page = is_from_nginx(nginx.get("body", "")) or nginx.get("body") == ""
    if not own_page and nginx["body"] != ours["body"]:
        found.append(f"body {nginx['body'][:300]!r}\n         ours {ours['body'][:300]!r}")
    before = [tuple(one) for one in nginx.get("headers", [])]
    after = [tuple(one) for one in ours.get("headers", [])]
    names = {name for name, _ in before}
    after = [one for one in after if one[0] not in MORE - names]
    if own_page or nginx["status"] == 301:
        before = [one for one in before if one[0] != "content-type"]
        after = [one for one in after if one[0] != "content-type"]
    if before != after:
        gone = [": ".join(one) for one in before if one not in after]
        new = [": ".join(one) for one in after if one not in before]
        found.append(f"headers only NGINX {gone}, only ours {new}")
    return found


def write_site(folder: Path) -> None:
    """Files that always have the same time, so that their marks are the same too."""
    site = folder / "site"
    (site / "empty").mkdir(parents=True)
    files = {"index.html": b"<p>home", "notes.txt": b"0123456789", "app.css": b"a {}" * 100}
    files["app.css.gz"] = gzip.compress(files["app.css"], mtime=0)
    for name, content in files.items():
        (site / name).write_bytes(content)
        os.utime(site / name, (1_700_000_000, 1_700_000_000))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true", help="ask a real NGINX again")
    parser.add_argument("--show", action="store_true", help="print the imported config")
    parser.add_argument("--program", type=Path, default=PROGRAM, help="which Limentin")
    options = parser.parse_args()
    serve(BACKEND, "app")
    serve(API, "api")
    kept = HERE / "answers.json"
    names = [name_of(*request) for request in requests()]
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        # The workers of NGINX run as another user when root starts it.
        folder.chmod(0o755)
        write_site(folder)
        (folder / "passwords").write_text(PASSWORDS)
        if options.record:
            if not shutil.which("nginx"):
                sys.exit("there is no nginx in the PATH")
            fill("proxy.conf", folder)
            version = subprocess.run(["nginx", "-v"], capture_output=True, text=True).stderr
            answers = run(["nginx", "-p", name, "-c", fill("nginx.conf", folder)], folder)
            lines = [json.dumps({"request": one, **what}) for one, what in zip(names, answers)]
            text = f'{{"nginx": {json.dumps(version.split("/")[-1].strip())}, "answers": [\n'
            kept.write_text(text + ",\n".join(lines) + "\n]}\n")
        recorded = json.loads(kept.read_text())
        if [one["request"] for one in recorded["answers"]] != names:
            sys.exit("requests.txt has changed: run this once with --record")
        program = str(options.program.resolve())
        fill("proxy.conf", folder)
        imported = str(folder / "imported.toml")
        subprocess.run([program, "import", fill("nginx.conf", folder), imported], check=True)
        if options.show:
            print(Path(imported).read_text())
        wrong = 0
        for title, config in [("by hand", fill("limentin.toml", folder)), ("imported", imported)]:
            wrong += compare(title, names, recorded, run([program, "run", config], folder))
    sys.exit(wrong > 0)


def compare(title: str, names: list[str], recorded: dict, ours: list[dict]) -> int:
    """Prints what is different, and says how much of it nobody wants."""
    print(f"--- translated {title} ---")
    same = wanted = wrong = 0
    for request, nginx, answer_of_ours in zip(names, recorded["answers"], ours):
        found = differences(nginx, answer_of_ours)
        if not found:
            same += 1
        elif request in WANTED:
            wanted += 1
            print(f"{request}\n  on purpose: {WANTED[request]}")
        else:
            wrong += 1
            print(request, *found, sep="\n  WRONG: ")
    print(f"NGINX {recorded['nginx']}: {same} the same, {wanted} different on purpose, {wrong} wrong")
    return wrong


if __name__ == "__main__":
    main()
