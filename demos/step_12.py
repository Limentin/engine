"""Step 12: an application without any sign-in gets one from an identity provider. Expired, forged
and stolen tokens are refused, partners come in with keys, and links expire.

Usage: python3 demos/step_12.py
Needs the command openssl, which signs for the identity provider.
"""

from __future__ import annotations

import base64
import hashlib
import html
import http.client
import http.cookiejar
import json
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
WEB, APP, PROVIDER = 18473, 18474, 18475
HERE = f"http://127.0.0.1:{WEB}"
ISSUER = f"http://127.0.0.1:{PROVIDER}"

CONFIG = """\
[admin]
socket = "{folder}/admin.sock"

[[virtual_servers]]
name = "web"
listen = "127.0.0.1:18473"
rules = [
  {{ security_headers = {{}}, credentials = "app" }},
  {{ when = "path starts_with '/api/'", token = "api", headers = {{ set = {{ X-User = "${{user}}" }} }} }},
  {{ when = "path starts_with '/partners/'", api_key = "partners",
    headers = {{ set = {{ X-User = "${{user}}" }} }} }},
  {{ when = "path starts_with '/files/'", signed_link = {{ secret_file = "{folder}/links" }} }},
  {{ when = "path starts_with '/wiki'", sign_in = "staff",
    headers = {{ set = {{ X-User = "${{user}}", X-Team = "${{identity.team}}" }} }} }},
]
routes = [{{ path = "/", pool = "app", idle_seconds = {idle} }}]

[[pools]]
name = "app"
servers = ["127.0.0.1:18474"]

[[sign_ins]]
name = "staff"
issuer = "http://127.0.0.1:18475"
client_id = "wiki"
client_secret_file = "{folder}/client"

[[tokens]]
name = "api"
issuer = "http://127.0.0.1:18475"
audience = "shop"
leeway_seconds = 0

[[api_keys]]
name = "partners"
file = "{folder}/keys"
plans.small = {{ requests = 3, per = "month" }}

[[credentials]]
name = "app"
token_url = "http://127.0.0.1:18475/token"
client_id = "gateway"
client_secret_file = "{folder}/client"
"""


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Key:
    """Signs with RS256."""

    def __init__(self, folder: Path, name: str) -> None:
        self.file, self.name = folder / f"{name}.pem", name
        run = ["openssl", "genrsa", "-out", str(self.file), "2048"]
        subprocess.run(run, check=True, capture_output=True)
        run = ["openssl", "rsa", "-in", str(self.file), "-noout", "-modulus"]
        said = subprocess.run(run, check=True, capture_output=True, text=True).stdout
        self.modulus = bytes.fromhex(said.strip().partition("=")[2])

    def public(self) -> dict[str, str]:
        return {"kty": "RSA", "kid": self.name, "n": encode(self.modulus), "e": "AQAB"}

    def sign(self, claims: dict[str, object], name: str = "") -> str:
        head = {"alg": "RS256", "kid": name or self.name}
        text = ".".join(encode(json.dumps(part).encode()) for part in (head, claims))
        run = ["openssl", "dgst", "-sha256", "-sign", str(self.file)]
        seal = subprocess.run(run, input=text.encode(), check=True, capture_output=True).stdout
        return f"{text}.{encode(seal)}"


class Server(ThreadingHTTPServer):
    request_queue_size = 1000
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = -1

    def answer(self, status: int, body: bytes, kind: str, **headers: str) -> None:
        self.send_response(status)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def form(self) -> dict[str, str]:
        text = self.rfile.read(int(self.headers["content-length"] or 0)).decode()
        return dict(urllib.parse.parse_qsl(text))

    def log_message(self, *_: object) -> None:
        pass


class App(Handler):
    """It believes whatever is in its headers, like many tools inside of a company."""

    def do_GET(self) -> None:
        names = ("x-user", "x-team", "authorization", "cookie", "x-api-key")
        seen = {name: self.headers[name] for name in names if self.headers[name]}
        self.answer(200, json.dumps({"path": self.path, **seen}).encode(), "application/json")


class Provider(Handler):
    key: Key
    asked: Counter[str] = Counter()
    codes: dict[str, dict[str, str]] = {}
    people = {"kim": ("correct horse", "sales")}

    def do_GET(self) -> None:
        path, _, query = self.path.partition("?")
        Provider.asked[path] += 1
        if path == "/authorize":
            fields = dict(urllib.parse.parse_qsl(query))
            hidden = "".join(
                f'<input type="hidden" name="{html.escape(name)}" value="{html.escape(value)}">'
                for name, value in fields.items()
            )
            self.answer(200, f'<form method="post">{hidden}</form>'.encode(), "text/html")
        elif path == "/out":
            back = dict(urllib.parse.parse_qsl(query))["post_logout_redirect_uri"]
            self.answer(302, b"", "text/plain", location=back)
        elif path == "/keys":
            self.json({"keys": [Provider.key.public()]})
        else:
            places = {"authorization": "authorize", "token": "token", "end_session": "out"}
            said = {f"{name}_endpoint": f"{ISSUER}/{place}" for name, place in places.items()}
            self.json({"issuer": ISSUER, "jwks_uri": f"{ISSUER}/keys", **said})

    def do_POST(self) -> None:
        form = self.form()
        Provider.asked[f"{self.path.partition('?')[0]} {form.get('grant_type', '')}".strip()] += 1
        if self.path.startswith("/authorize"):
            password, _ = Provider.people.get(form["name"], ("", ""))
            if form["password"] != password:
                self.answer(403, b"wrong password", "text/plain")
                return
            code = secrets.token_urlsafe()
            Provider.codes[code] = form
            query = urllib.parse.urlencode({"code": code, "state": form["state"]})
            self.answer(303, b"", "text/plain", location=f"{form['redirect_uri']}?{query}")
            return
        name, _, secret = base64.b64decode(self.headers["authorization"][6:]).decode().partition(":")
        if secret != "client-secret":
            self.json({"error": "invalid_client"}, 401)
        elif form["grant_type"] == "client_credentials":
            self.json({"access_token": "gateway-token", "expires_in": 3600})
        else:
            began = Provider.codes.pop(form["code"], {})
            verifier = encode(hashlib.sha256(form["code_verifier"].encode()).digest())
            if began.get("code_challenge") != verifier or began["client_id"] != name:
                self.json({"error": "invalid_grant"}, 400)
                return
            user = began["name"]
            claims = {"sub": user, "sid": f"at-{user}", "team": Provider.people[user][1]}
            token = Provider.key.sign(self.claims(name, nonce=began["nonce"], **claims))
            self.json({"id_token": token, "access_token": secrets.token_urlsafe()})

    @staticmethod
    def claims(audience: str, seconds: int = 60, **more: object) -> dict[str, object]:
        return {"iss": ISSUER, "aud": audience, "exp": int(time.time()) + seconds, **more}

    def json(self, value: object, status: int = 200) -> None:
        self.answer(status, json.dumps(value).encode(), "application/json")


def ask(path: str, **headers: str) -> tuple[int, dict[str, str], str]:
    client = http.client.HTTPConnection("127.0.0.1", WEB, timeout=30)
    client.request("GET", path, headers={name.replace("_", "-"): one for name, one in headers.items()})
    answer = client.getresponse()
    got = {name.lower(): value for name, value in answer.getheaders()}
    body = answer.read().decode()
    client.close()
    return answer.status, got, body


class Browser:
    """Follows redirects and keeps cookies."""

    def __init__(self) -> None:
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(self.cookies)
        )
        self.opener.addheaders = [("Accept", "text/html")]

    def open(self, address: str, form: dict[str, str] | None = None) -> tuple[int, str, str]:
        data = urllib.parse.urlencode(form).encode() if form else None
        try:
            with self.opener.open(address, data, timeout=30) as page:
                return page.status, page.url, page.read().decode()
        except urllib.error.HTTPError as error:
            return error.code, error.url, error.read().decode()

    def sign_in(self, address: str, name: str, password: str) -> tuple[int, str, str]:
        _, place, _ = self.open(address)
        fields = dict(urllib.parse.parse_qsl(place.partition("?")[2]))
        return self.open(f"{ISSUER}/authorize", {**fields, "name": name, "password": password})

    def cookie(self) -> str:
        return "; ".join(f"{one.name}={one.value}" for one in self.cookies)


class Demo:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.good = True
        (folder / "client").write_text("client-secret\n")
        (folder / "links").write_text(secrets.token_urlsafe())
        said = self.run("key", "shop", "small").splitlines()
        self.key = said[1]
        (folder / "keys").write_text(said[-1] + "\n")
        self.configure(60)

    def configure(self, idle: int) -> None:
        (self.folder / "limentin.toml").write_text(CONFIG.format(folder=self.folder, idle=idle))

    def say(self, what: str, got: object, wanted: object) -> None:
        fine = got == wanted
        self.good &= fine
        print(f"{'ok   ' if fine else 'WRONG'} {what}: {got}" + ("" if fine else f", not {wanted}"))

    def run(self, *words: str) -> str:
        done = subprocess.run([PROGRAM, *words], capture_output=True, text=True)
        return done.stdout.strip() or done.stderr.strip()

    def command(self, word: str, *words: str) -> str:
        return self.run(word, str(self.folder / "admin.sock"), *words)

    def people(self) -> None:
        print("\nAn application without a sign-in, for people")
        self.say("a script without a session", ask("/wiki/page")[0], 401)
        self.say("somebody who says that they are kim", ask("/wiki/page", X_User="kim")[0], 401)
        browser = Browser()
        self.say("a wrong password", browser.sign_in(f"{HERE}/wiki/page?a=1", "kim", "x")[0], 403)
        status, place, body = browser.sign_in(f"{HERE}/wiki/page?a=1", "kim", "correct horse")
        self.say("the right one leads to the page", (status, place), (200, f"{HERE}/wiki/page?a=1"))
        seen = {"path": "/wiki/page?a=1", "x-user": "kim", "x-team": "sales"}
        wanted = {**seen, "authorization": "Bearer gateway-token"}
        self.say("what the application sees", json.loads(body), wanted)
        self.configure(61)
        self.command("reload")
        self.say("after a reload", browser.open(f"{HERE}/wiki/page")[0], 200)
        stolen = browser.cookie()
        self.say("a copy of the cookie", ask("/wiki/page", Cookie=stolen)[0], 200)
        self.say("signing out ends at", browser.open(f"{HERE}/.sign-in/out")[1], f"{HERE}/.sign-in/bye")
        self.say("the copy after that", ask("/wiki/page", Cookie=stolen)[0], 401)
        browser.sign_in(f"{HERE}/wiki", "kim", "correct horse")
        self.say("signed in again", ask("/wiki", Cookie=browser.cookie())[0], 200)
        event = {"http://schemas.openid.net/event/backchannel-logout": {}}
        token = Provider.key.sign(Provider.claims("wiki", sid="at-kim", events=event))
        form = urllib.parse.urlencode({"logout_token": token}).encode()
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
            f"{HERE}/.sign-in/back-channel", form
        ) as answer:
            self.say("the provider ends the session", answer.status, 200)
        self.say("the cookie after that", ask("/wiki", Cookie=browser.cookie())[0], 401)
        browser.sign_in(f"{HERE}/wiki", "kim", "correct horse")
        self.say("limentin sign-out", self.command("sign-out", "staff", "kim"), "1 session is over")
        self.say("the cookie after that", ask("/wiki", Cookie=browser.cookie())[0], 401)

    def programs(self) -> None:
        print("\nPrograms with a token")
        key, claims = Provider.key, Provider.claims
        good = key.sign(claims("shop", sub="robot"))
        status, _, body = ask("/api/x", Authorization=f"Bearer {good}")
        self.say("a good one", (status, json.loads(body)["x-user"]), (200, "robot"))
        short = key.sign(claims("shop", 2, sub="robot"))
        self.say("one for two seconds", ask("/api/x", Authorization=f"Bearer {short}")[0], 200)
        time.sleep(2.1)
        status, headers, _ = ask("/api/x", Authorization=f"Bearer {short}")
        self.say("the same one after them", status, 401)
        print(f"      it says: {headers['www-authenticate']}")
        thief = Key(self.folder, "thief")
        head, _, seal = good.split(".")
        boss = encode(json.dumps(claims("shop", sub="boss")).encode())
        for what, token in (
            ("one for another service", key.sign(claims("bank", sub="robot"))),
            ("one with another name in it", f"{head}.{boss}.{seal}"),
            ("one that a thief signed", thief.sign(claims("shop", sub="boss"), key.name)),
            ("one without a signature", f"{encode(b'{"alg":"none"}')}.{boss}."),
        ):
            self.say(what, ask("/api/x", Authorization=f"Bearer {token}")[0], 401)
        with ThreadPoolExecutor(50) as pool:
            asked = [pool.submit(ask, "/api/x", Authorization=f"Bearer {good}") for _ in range(1000)]
            self.say("1,000 requests", Counter(one.result()[0] for one in asked), {200: 1000})
        self.say("how often the gateway fetched the keys", Provider.asked["/keys"], 2)
        fetched = Provider.asked["/token client_credentials"]
        self.say("how often it fetched its own token", fetched, 1)

    def partners(self) -> None:
        print("\nPartners with a key, and links")
        self.say("without a key", ask("/partners/x")[0], 401)
        statuses = [ask("/partners/x", X_API_Key=self.key) for _ in range(4)]
        self.say("a key for three requests", [one[0] for one in statuses], [200, 200, 200, 429])
        self.say("what is left after the first", statuses[0][1]["ratelimit"].split(";")[1], "r=2")
        self.say("whether the application sees the key", "x-api-key" in statuses[0][2], False)
        link = self.run("sign", str(self.folder / "links"), "/files/report.pdf", "10")
        self.say("a link", ask(link)[0], 200)
        self.say("the same for another file", ask(link.replace("report", "salaries"))[0], 403)
        end = dict(urllib.parse.parse_qsl(link.partition("?")[2]))["expires"]
        self.say("the same with a later end", ask(link.replace(end, str(int(end) + 9)))[0], 403)
        old = self.run("sign", str(self.folder / "links"), "/files/report.pdf", "0")
        self.say("one that has expired", ask(old)[0], 403)


def main() -> None:
    if not PROGRAM.exists():
        sys.exit("first: cargo build --release")
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        Provider.key = Key(folder, "provider")
        for port, handler in ((APP, App), (PROVIDER, Provider)):
            server = Server(("127.0.0.1", port), handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
        demo = Demo(folder)
        run = [PROGRAM, "run", folder / "limentin.toml"]
        gateway = subprocess.Popen(run, stderr=(folder / "log").open("w"))
        try:
            for _ in range(200):
                time.sleep(0.05)
                try:
                    ask("/")
                    break
                except OSError:
                    pass
            else:
                sys.exit((folder / "log").read_text())
            demo.people()
            demo.programs()
            demo.partners()
        finally:
            gateway.terminate()
            gateway.wait()
        if not demo.good:
            print((folder / "log").read_text())
            sys.exit("something is WRONG")
        print("\nPassed.")


if __name__ == "__main__":
    main()
