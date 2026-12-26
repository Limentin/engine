"""Step 2: servers die, drain and get replaced under load, while the config is reloaded.

Usage: python3 demos/step_2.py [RELOADS]

Three real server processes, a real gateway and 48 clients that never stop asking. Meanwhile:
one server is killed, one is drained and stopped, a new one takes its place, and the config is
reloaded 100 times. Then it says how many requests failed, and when.
"""

from __future__ import annotations

import asyncio
import json
import re
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
WEB, A, B, C, D = 18473, 18474, 18475, 18476, 18477
CLIENTS = 48

CONFIG = """\
[[virtual_servers]]
name = "shop"
listen = "127.0.0.1:{web}"
routes = [{{ path = "/", pool = "shop" }}]

[[pools]]
name = "shop"
balance = "least-connections"
servers = [
  {{ address = "127.0.0.1:{a}", weight = 1 }},
  "127.0.0.1:{b}",
  "127.0.0.1:{c}",
]
health = {{ path = "/health", interval_seconds = 1, timeout_seconds = 1, fall = 2, rise = 1 }}

[admin]
socket = "{socket}"
"""


async def read_message(reader: asyncio.StreamReader) -> tuple[str, bytes]:
    head = (await reader.readuntil(b"\r\n\r\n")).decode()
    length = re.search(r"content-length: (\d+)", head, re.IGNORECASE)
    return head, await reader.readexactly(int(length[1]) if length else 0)


async def backend(port: int) -> None:
    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                _, body = await read_message(reader)
                await asyncio.sleep(0.005)
                text = f"{port} got {len(body)}".encode()
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(text) + text)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", port, backlog=1024)
    await server.serve_forever()


class Load:
    def __init__(self) -> None:
        self.good: Counter[str] = Counter()
        self.failed: list[tuple[float, str]] = []
        self.slowest = 0.0
        self.running = True

    async def client(self, number: int) -> None:
        connection: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None
        # One in four sends a POST, which the gateway must never send twice.
        method, body = ("POST", b"x" * 1000) if number % 4 == 0 else ("GET", b"")
        head = f"{method} /{number} HTTP/1.1\r\nHost: shop\r\nContent-Length: {len(body)}\r\n\r\n"
        request = head.encode() + body
        while self.running:
            start = time.monotonic()
            try:
                if connection is None:
                    connection = await asyncio.open_connection("127.0.0.1", WEB)
                reader, writer = connection
                writer.write(request)
                answer, text = await asyncio.wait_for(read_message(reader), 20)
                status = answer.split(" ", 2)[1]
                if status == "200":
                    self.good[text.decode().split()[0]] += 1
                else:
                    self.failed.append((time.monotonic(), f"{method}: {status} {text.decode().strip()}"))
                if "connection: close" in answer.lower():
                    writer.close()
                    connection = None
            except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError) as error:
                self.failed.append((time.monotonic(), f"{method}: {type(error).__name__}"))
                if connection:
                    connection[1].close()
                connection = None
            self.slowest = max(self.slowest, time.monotonic() - start)


class Demo:
    def __init__(self, folder: Path, reloads: int) -> None:
        self.file = folder / "config.toml"
        self.socket = folder / "api"
        self.reloads = reloads
        self.reloaded = 0
        self.processes: dict[int, subprocess.Popen[bytes]] = {}
        self.start = time.monotonic()

    def say(self, text: str) -> None:
        print(f"{time.monotonic() - self.start:6.1f} s  {text}", flush=True)

    def start_backend(self, port: int) -> None:
        command = [sys.executable, __file__, "--backend", str(port)]
        self.processes[port] = subprocess.Popen(command)

    async def api(self, method: str, path: str, body: str = "") -> str:
        reader, writer = await asyncio.open_unix_connection(str(self.socket))
        head = f"{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {len(body)}\r\n\r\n"
        writer.write((head + body).encode())
        answer, text = await read_message(reader)
        writer.close()
        if " 200 " not in answer.split("\r\n")[0]:
            raise RuntimeError(f"{method} {path}: {text.decode()}")
        return text.decode()

    async def server(self, port: int) -> dict[str, object]:
        status = json.loads(await self.api("GET", "/status"))
        servers = status["pools"][0]["servers"]
        return next(server for server in servers if server["address"].endswith(f":{port}"))

    async def wait_for(self, port: int, key: str, value: object) -> None:
        for _ in range(200):
            if (await self.server(port))[key] == value:
                return
            await asyncio.sleep(0.05)
        raise RuntimeError(f"{port} never got to {key} = {value}: {await self.server(port)}")

    async def reload(self, until: int) -> None:
        """Reloads from the file, with another weight each time, until the count is reached."""
        while self.reloaded < until:
            text = self.file.read_text()
            weight = 1 + self.reloaded % 3
            self.file.write_text(re.sub(r"weight = \d", f"weight = {weight}", text, count=1))
            await self.api("POST", "/config/reload")
            self.reloaded += 1
            await asyncio.sleep(0.05)

    async def run(self) -> bool:
        self.file.write_text(CONFIG.format(web=WEB, a=A, b=B, c=C, socket=self.socket))
        for port in (A, B, C):
            self.start_backend(port)
        await asyncio.sleep(1)
        self.processes[WEB] = subprocess.Popen([str(PROGRAM), "run", str(self.file)])
        for port in (A, B, C):
            for _ in range(100):
                if self.socket.exists():
                    break
                await asyncio.sleep(0.05)
            await self.wait_for(port, "state", "up")
        part = self.reloads // 4
        load = Load()
        clients = [asyncio.create_task(load.client(number)) for number in range(CLIENTS)]
        await self.reload(part)
        self.say(f"{part} reloads done")

        self.processes[B].send_signal(signal.SIGKILL)
        self.say(f"server {B} killed")
        await self.wait_for(B, "state", "down")
        marked_down = time.monotonic()
        self.say(f"server {B} is marked down")
        await self.reload(2 * part)

        await self.api("PATCH", f"/pools/shop/servers/127.0.0.1:{C}", '{"state":"drain"}')
        await self.api("POST", "/config/save")
        self.say(f"server {C} drains")
        await self.wait_for(C, "active", 0)
        self.processes[C].terminate()
        self.say(f"server {C} was empty and is stopped")
        await self.reload(3 * part)

        self.start_backend(D)
        await self.api("POST", "/pools/shop/servers", json.dumps({"address": f"127.0.0.1:{D}"}))
        for port in (B, C):
            await self.api("DELETE", f"/pools/shop/servers/127.0.0.1:{port}")
        await self.api("POST", "/config/save")
        self.say(f"server {D} takes the place of {B} and {C}")
        await self.wait_for(D, "state", "up")
        await self.reload(self.reloads)
        await asyncio.sleep(1)
        load.running = False
        await asyncio.gather(*clients)
        self.say(f"{self.reloaded} reloads done")

        print("\n" + await self.api("GET", "/status?format=text"))
        late = [text for at, text in load.failed if at > marked_down]
        early = Counter(text for at, text in load.failed if at <= marked_down)
        print(f"{sum(load.good.values())} requests answered: {dict(load.good)}")
        print(f"Slowest: {load.slowest * 1000:.0f} ms")
        print(f"Failed before server {B} was marked down: {early.total()} {dict(early) or ''}")
        print(f"Failed after that: {len(late)} {dict(Counter(late)) or ''}")
        gateway = self.processes[WEB]
        gateway.terminate()
        stopped = gateway.wait(20) == 0
        used = all(load.good[str(port)] for port in (A, B, C, D))
        return not late and stopped and used


def main() -> int:
    if sys.argv[1:2] == ["--backend"]:
        try:
            asyncio.run(backend(int(sys.argv[2])))
        except KeyboardInterrupt:
            pass
        return 0
    ports = [str(port) for port in (WEB, A, B, C, D)]
    checked = subprocess.run([sys.executable, str(ENGINE / "demos/check_ports.py"), *ports])
    if checked.returncode:
        return 1
    subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=ENGINE, check=True)
    with tempfile.TemporaryDirectory() as folder:
        demo = Demo(Path(folder), int(sys.argv[1]) if len(sys.argv) > 1 else 100)
        try:
            good = asyncio.run(demo.run())
        finally:
            for process in demo.processes.values():
                process.kill()
                process.wait()
    print("Passed." if good else "Not passed.")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
