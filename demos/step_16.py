"""Step 16: two model servers and one outside provider behind one address. A server stops, both
stop, and nobody gets an error. A user over budget is refused.

Usage: python3 demos/step_16.py
"""

from __future__ import annotations

import collections
import http.client
import json
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
WEB, ONE, TWO, OUTSIDE, TOOLS = range(18473, 18478)
KEY = "the-real-key"

CONFIG = """\
[admin]
socket = "{folder}/admin.sock"

[[virtual_servers]]
name = "models"
listen = "127.0.0.1:18473"
routes = [{{ path = "/v1", ai = "models" }}, {{ path = "/tools", mcp = "tools" }}]
rules = [{{ answer_headers = {{ set = {{ x-provider = "${{ai.provider}}", x-server = "${{server}}" }} }} }}]

[[ai_providers]]
name = "own"
pool = "own"
load_path = "/metrics"

[[ai_providers]]
name = "outside"
pool = "outside"
speaks = "anthropic"
key_file = "{folder}/key"

[[ai]]
name = "models"
usage_file = "{folder}/usage"

[[ai.models]]
name = "chat"
aliases = ["gpt-*"]
to = [{{ provider = "own", model = "small" }}]
otherwise = [{{ provider = "outside", model = "large", price = {{ input = 4, output = 20 }} }}]

[[ai.budgets]]
name = "each-day"
by = "${{header.x-user}}"
tokens = 500
per = "day"
when = "header.x-user == 'ben'"

[[mcp]]
name = "tools"
pool = "tools"
tools = [{{ allow = ["read_*"] }}]

[[access_logs]]
file = "{folder}/log"
line = '${{header.x-user}} ${{ai.model}} ${{ai.provider}} in=${{ai.tokens_in}} out=${{ai.tokens_out}} first=${{ai.first_word_ms}}ms'

[[pools]]
name = "own"
servers = ["127.0.0.1:18474", "127.0.0.1:18475"]
[[pools]]
name = "outside"
servers = ["127.0.0.1:18476"]
[[pools]]
name = "tools"
servers = ["127.0.0.1:18477"]
"""
WORDS = ["Good", " morning", " from", " the", " model"]


class Server(BaseHTTPRequestHandler):
    """What a model server, an outside provider and a server with tools have in common."""

    protocol_version = "HTTP/1.1"
    seen: list[tuple[int, dict, dict]]
    busy: collections.Counter
    stopped: set[int]

    def log_message(self, *_: object) -> None:
        pass

    def tell(self, body: bytes, kind: str = "application/json") -> None:
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def event(self, data: dict | str, name: str = "") -> None:
        text = data if isinstance(data, str) else json.dumps(data)
        text = (f"event: {name}\n" if name else "") + f"data: {text}\n\n"
        self.wfile.write(f"{len(text):x}\r\n{text}\r\n".encode())
        self.wfile.flush()

    def do_GET(self) -> None:
        busy = Server.busy[self.server.server_port]
        page = f"vllm:num_requests_running {busy}\nvllm:num_requests_waiting 0\n"
        self.tell(page.encode(), "text/plain")

    def do_POST(self) -> None:
        port = self.server.server_port
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if port in Server.stopped:
            self.close_connection = True
            return None
        Server.seen.append((port, dict(self.headers), body))
        if port == TOOLS:
            tools = [{"name": "read_page"}, {"name": "delete_page"}]
            result = {"tools": tools} if body["method"] == "tools/list" else {"content": []}
            return self.tell(json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode())
        Server.busy[port] += 1
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            (self.outside if port == OUTSIDE else self.own)()
            self.wfile.write(b"0\r\n\r\n")
        except OSError:
            self.close_connection = True
        finally:
            Server.busy[port] -= 1

    def own(self) -> None:
        for word in WORDS:
            time.sleep(0.02)
            self.event({"choices": [{"index": 0, "delta": {"content": word}}]})
        self.event({"choices": [], "usage": {"prompt_tokens": 100, "completion_tokens": 5}})
        self.event("[DONE]")

    def outside(self) -> None:
        start = {"type": "message_start", "message": {"id": "m", "usage": {"input_tokens": 100}}}
        self.event(start, "message_start")
        for word in WORDS:
            delta = {"type": "text_delta", "text": word}
            self.event({"type": "content_block_delta", "delta": delta}, "content_block_delta")
        end = {"type": "message_delta", "delta": {"stop_reason": "end_turn"}}
        self.event({**end, "usage": {"output_tokens": 5}}, "message_delta")
        self.event({"type": "message_stop"}, "message_stop")


def serve(port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), Server)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    return server


def stop(server: ThreadingHTTPServer) -> None:
    """Nobody listens there any more, and whatever waits in open connections gets no answer."""
    Server.stopped.add(server.server_port)
    server.shutdown()
    server.server_close()


def post(path: str, body: dict, user: str = "ann") -> tuple[int, dict, str]:
    connection = http.client.HTTPConnection("127.0.0.1", WEB, timeout=30)
    headers = {"Authorization": "Bearer key-of-the-client", "X-User": user}
    connection.request("POST", path, json.dumps(body), headers)
    answer = connection.getresponse()
    text = answer.read().decode()
    connection.close()
    return answer.status, {k.lower(): v for k, v in answer.getheaders()}, text


def chat(prompt: str, user: str = "ann", model: str = "gpt-5") -> tuple[int, str, str]:
    """The status, who answered, and the words."""
    message = {"role": "user", "content": prompt}
    asked = {"model": model, "stream": True, "messages": [message]}
    status, headers, text = post("/v1/chat/completions", asked, user)
    if status != 200:
        return status, headers.get("retry-after", ""), json.loads(text)["error"]["message"]
    events = [line[6:] for line in text.splitlines() if line.startswith("data: ")]
    assert events[-1] == "[DONE]", text
    choices = [choice for one in events[:-1] for choice in json.loads(one)["choices"]]
    words = "".join(choice["delta"].get("content") or "" for choice in choices)
    who = headers["x-server"].rsplit(":", 1)[-1] if headers["x-provider"] == "own" else "outside"
    return status, who, words


def many(count: int, start: str) -> collections.Counter:
    """Asks for all of them, 10 at a time, and counts who answered."""
    with ThreadPoolExecutor(10) as pool:
        answers = list(pool.map(chat, [f"{start} {number}" for number in range(count)]))
    wrong = [one for one in answers if one[0] != 200 or one[2] != "".join(WORDS)]
    assert not wrong, wrong[:3]
    return collections.Counter(who for _, who, _ in answers)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="limentin-") as folder:
        demo(Path(folder))


def demo(folder: Path) -> None:
    Server.seen, Server.busy, Server.stopped = [], collections.Counter(), set()
    (folder / "key").write_text(KEY)
    (folder / "limentin.toml").write_text(CONFIG.format(folder=folder))
    servers = {port: serve(port) for port in (ONE, TWO, OUTSIDE, TOOLS)}
    gateway = subprocess.Popen([PROGRAM, "run", folder / "limentin.toml"])
    try:
        for _ in range(100):
            try:
                connection = http.client.HTTPConnection("127.0.0.1", WEB, timeout=5)
                connection.request("GET", "/v1/models")
                models = json.loads(connection.getresponse().read())
                break
            except OSError:
                time.sleep(0.05)
        print("One address")
        print("  its models:", [model["id"] for model in models["data"]])
        answer = chat("Hello")
        print("  a question to gpt-5:", answer)
        assert answer[2] == "".join(WORDS) and answer[1] != "outside"
        port, headers, body = Server.seen[-1]
        print("  what the server was asked for:", body["model"])
        assert body["model"] == "small" and "Authorization" not in headers
        time.sleep(1.2)
        spread = many(100, "Question")
        print("  100 more:", dict(spread))
        assert min(spread[str(ONE)], spread[str(TWO)]) >= 25
        long = "The same long text. " * 500
        same = {chat(long + str(number))[1] for number in range(5)}
        print("  5 that begin with the same long text went to", len(same), "server")
        assert len(same) == 1

        print("\nA server stops in the middle of it")
        timer = threading.Timer(0.3, stop, [servers[ONE]])
        timer.start()
        counted = many(150, "Another")
        timer.join()
        print("  150 questions, all answered:", dict(counted))
        assert counted[str(TWO)] > 75
        stop(servers[TWO])
        counted = many(30, "More")
        print("  the other one stops too:", dict(counted))
        assert counted["outside"] == 30
        _, headers, body = Server.seen[-1]
        print("  the outside provider got its key and its own words:", body["model"])
        names = {name.lower(): value for name, value in headers.items()}
        assert names["x-api-key"] == KEY and "authorization" not in names
        assert body["messages"][0]["role"] == "user" and "stream_options" not in body

        print("\nBen may use 500 tokens a day")
        answers = [chat(f"Ben {number}", "ben") for number in range(7)]
        print("  his answers:", [answer[0] for answer in answers])
        print("  the last one:", answers[-1][2])
        assert answers[0][0] == 200 and answers[-1][0] == 429
        assert chat("Ann")[0] == 200, "others go on"

        print("\nTools")
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        listed = json.loads(post("/tools", call)[2])["result"]["tools"]
        print("  in the list:", [tool["name"] for tool in listed])
        assert listed == [{"name": "read_page"}]
        call = {**call, "method": "tools/call", "params": {"name": "delete_page"}}
        refused = json.loads(post("/tools", call)[2])
        print("  delete_page:", refused["error"]["message"])

        log = (folder / "log").read_text()
        print("\nA line of the log:", log.splitlines()[-4])
        assert "Question" not in log and KEY not in log
        subprocess.run([PROGRAM, "status", folder / "admin.sock"], check=True)
        print("\nPassed.")
    finally:
        gateway.terminate()
        gateway.wait()


if __name__ == "__main__":
    main()
