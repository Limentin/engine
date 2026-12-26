"""Step 15: many connected devices with MQTT, two gateways and two brokers. Each device always
finds the same broker, one that publishes for another is refused, and when a broker is drained, its
devices move to the other one little by little.

Usage: python3 demos/step_15.py [number of devices]
Needs nothing else. Devices and brokers are simulated in this file.
"""

from __future__ import annotations

import asyncio
import collections
import http.client
import json
import multiprocessing
import platform
import resource
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
GATEWAYS = (18473, 18474)
BROKERS = {"a": 18475, "b": 18476}
DRAIN = 20
# "plant" with the password "secret", as `htpasswd` or `openssl passwd -6` would write it.
USERS = (
    "plant:$6$limentin$D7yec06cEZiPshVbrf7lbiECWs9tILrCJ1EvilX0fXOJE98A"
    "nAjhRem7HWxiyoQBUGJLNpOkS6hHNERhv.b0U0\n"
)
CONFIG = """\
[admin]
socket = "{folder}/{port}.sock"

[[mqtt]]
name = "plant"
listen = "127.0.0.1:{port}"
pool = "brokers"
passwords = "{folder}/users"
drain_seconds = {drain}

[[mqtt.groups]]
name = "sensors"
when = 'mqtt.client ~ "^sensor-"'
publish = ["plant/${{mqtt.client}}/#"]
subscribe = ["plant/${{mqtt.client}}/#"]

[[pools]]
name = "brokers"
health = {{ mqtt = true, interval_seconds = 1 }}
servers = [
  "127.0.0.1:18475",
  {{ address = "127.0.0.1:18476", state = "{state}" }},
]
"""


def text(value: str) -> bytes:
    return len(value).to_bytes(2, "big") + value.encode()


def packet(first: int, body: bytes) -> bytes:
    length, size = b"", len(body)
    while True:
        size, low = size >> 7, size & 0x7F
        length += bytes([low | 0x80 if size else low])
        if not size:
            return bytes([first]) + length + body


class Packets(asyncio.Protocol):
    """One end of a connection. `got` hears each packet."""

    def __init__(self) -> None:
        self.buffer = b""

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def got(self, first: int, body: bytes) -> None:
        raise NotImplementedError

    def data_received(self, data: bytes) -> None:
        self.buffer += data
        while len(self.buffer) > 1:
            length, size = 0, 1
            while size < len(self.buffer):
                byte = self.buffer[size]
                length |= (byte & 0x7F) << (7 * (size - 1))
                size += 1
                if not byte & 0x80:
                    break
            else:
                return
            if len(self.buffer) < size + length:
                return
            first, body = self.buffer[0], self.buffer[size : size + length]
            self.buffer = self.buffer[size + length :]
            self.got(first, body)


class Broker(Packets):
    """Knows just enough: whoever asks for a topic hears which broker this is."""

    name = ""
    messages: collections.Counter[str] = collections.Counter()

    def got(self, first: int, body: bytes) -> None:
        kind = first >> 4
        if kind == 1:
            is_new = body[6] == 5
            self.transport.write(bytes([0x20, 3, 0, 0, 0]) if is_new else bytes([0x20, 2, 0, 0]))
        elif kind == 8:
            # MQTT 5.0, one topic, no properties.
            topic = body[5:-1].decode()
            self.transport.write(packet(0x90, body[:2] + b"\0\0"))
            home = topic.replace("#", "home")
            self.transport.write(packet(0x30, text(home) + b"\0" + self.name.encode()))
        elif kind == 3:
            topic = body[2 : 2 + body[1]].decode()
            Broker.messages[topic] += 1
            number = body[2 + body[1] : 4 + body[1]]
            self.transport.write(packet(0x40, number))
        elif kind == 14:
            self.transport.close()


def run_broker(name: str, port: int, questions, answers) -> None:
    async def serve() -> None:
        Broker.name = name
        loop = asyncio.get_running_loop()
        await loop.create_server(Broker, "127.0.0.1", port, backlog=1000)
        while True:
            await loop.run_in_executor(None, questions.get)
            answers.put(dict(Broker.messages))

    asyncio.run(serve())


class Device(Packets):
    def __init__(self, name: str) -> None:
        super().__init__()
        self.name = name
        self.home: asyncio.Future[str] = asyncio.get_running_loop().create_future()
        self.gone: asyncio.Future[float] = asyncio.get_running_loop().create_future()
        self.answers: asyncio.Queue[tuple[int, bytes]] = asyncio.Queue()
        self.goodbye = b""

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        super().connection_made(transport)
        login = text(self.name) + text("plant") + text("secret")
        hello = text("MQTT") + bytes([5, 0xC2, 0, 0, 0]) + login
        transport.write(packet(0x10, hello))

    def got(self, first: int, body: bytes) -> None:
        kind = first >> 4
        if kind == 2 and body[1] == 0:
            topic = f"plant/{self.name}/#"
            self.transport.write(packet(0x82, b"\0\1\0" + text(topic) + b"\0"))
        elif kind == 2:
            self.home.set_exception(ConnectionError(f"refused with {body[1]:#x}"))
        elif kind == 3:
            self.home.set_result(body.decode()[-1])
        elif kind == 14:
            self.goodbye = body
        elif kind != 9:
            self.answers.put_nowait((kind, body))

    def connection_lost(self, error: Exception | None) -> None:
        self.gone.set_result(time.monotonic())
        if not self.home.done():
            self.home.set_exception(ConnectionError("it hung up"))

    async def publish(self, topic: str) -> tuple[int, bytes]:
        """With QoS 1, so that there is an answer."""
        self.transport.write(packet(0x32, text(topic) + b"\0\7\0" + b"21.5"))
        return await asyncio.wait_for(self.answers.get(), 10)


async def come(name: str, port: int) -> Device:
    loop = asyncio.get_running_loop()
    _, device = await loop.create_connection(lambda: Device(name), "127.0.0.1", port)
    await asyncio.wait_for(asyncio.shield(device.home), 30)
    return device


async def all_come(names: dict[str, int]) -> list[Device]:
    """200 at the same time."""
    places = asyncio.Semaphore(200)

    async def one(name: str, port: int) -> Device:
        async with places:
            return await come(name, port)

    return await asyncio.gather(*(one(name, port) for name, port in names.items()))


class Demo:
    def __init__(self, folder: Path, count: int) -> None:
        self.folder, self.count, self.good = folder, count, True
        (folder / "users").write_text(USERS)
        self.write("enabled")

    def write(self, state: str) -> None:
        for port in GATEWAYS:
            text = CONFIG.format(folder=self.folder, port=port, drain=DRAIN, state=state)
            (self.folder / f"{port}.toml").write_text(text)

    def say(self, what: str, got: object, wanted: object) -> None:
        self.good &= got == wanted
        mark = "ok   " if got == wanted else "WRONG"
        print(f"  {mark} {what}: {got}" + ("" if got == wanted else f", not {wanted}"))

    def groups(self) -> dict[str, int]:
        """The numbers of both gateways together."""
        total: collections.Counter[str] = collections.Counter()
        for port in GATEWAYS:
            connection = http.client.HTTPConnection("localhost")
            connection.sock = socket.socket(socket.AF_UNIX)
            connection.sock.connect(str(self.folder / f"{port}.sock"))
            connection.request("GET", "/status")
            status = json.loads(connection.getresponse().read())
            for group in status["mqtt"][0]["groups"]:
                total.update({key: n for key, n in group.items() if isinstance(n, int)})
        return dict(total)

    async def play(self, heard) -> None:
        names = [f"sensor-{number}" for number in range(self.count)]
        middle = self.count // 2
        port_of = {name: GATEWAYS[index >= middle] for index, name in enumerate(names)}
        print(f"\n{self.count} devices come through two gateways")
        start = time.monotonic()
        devices = await all_come(port_of)
        print(f"  all are there after {time.monotonic() - start:.1f} s")
        homes = {device.name: device.home.result() for device in devices}
        sizes = collections.Counter(homes.values())
        print(f"  broker a has {sizes['a']}, broker b has {sizes['b']}")
        share = min(sizes.values()) / self.count
        self.say("both brokers have between 45 and 55 %", 0.45 < share, True)
        self.say("connected devices", self.groups()["active"], self.count)

        sample = names[:: max(1, self.count // 200)]
        others = {name: GATEWAYS[port_of[name] == GATEWAYS[0]] for name in sample}
        again = await all_come(others)
        same = all(device.home.result() == homes[device.name] for device in again)
        self.say(f"{len(sample)} of them find their broker through the other gateway", same, True)
        for device in again:
            device.transport.close()

        print("\nWho may publish where")
        one, other = devices[0], devices[1]
        kind, body = await one.publish(f"plant/{one.name}/temperature")
        self.say("on its own topic", (kind, body.hex()), (4, "0007"))
        kind, body = await one.publish(f"plant/{other.name}/temperature")
        self.say("on the topic of another: not authorized", (kind, body.hex()), (4, "000787"))
        messages = await heard()
        expected = {f"plant/{one.name}/temperature": 1}
        self.say("messages that the brokers heard", messages, expected)
        try:
            await come("stranger", GATEWAYS[0])
            stranger = "came in"
        except ConnectionError as error:
            stranger = str(error)
        self.say("a device without a group", stranger, "refused with 0x87")

        print(f"\nBroker b is drained in {DRAIN} seconds")
        self.write("drain")
        start = time.monotonic()
        for port in GATEWAYS:
            command = [PROGRAM, "reload", self.folder / f"{port}.sock"]
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        moved: list[tuple[float, float]] = []
        goodbyes: collections.Counter[str] = collections.Counter()

        async def move(device: Device) -> Device:
            left = await device.gone
            goodbyes[device.goodbye.hex()] += 1
            # A device that comes back at once, which is the worst that can happen.
            back = await come(device.name, port_of[device.name])
            moved.append((left - start, time.monotonic() - left))
            return back

        moving = [device for device in devices if homes[device.name] == "b"]
        staying = [device for device in devices if homes[device.name] == "a"]
        back = await asyncio.wait_for(asyncio.gather(*map(move, moving)), DRAIN + 60)
        self.say("all of its devices are at broker a now",
                 {device.home.result() for device in back}, {"a"})
        self.say("nobody else had to move", any(device.gone.done() for device in staying), False)
        self.say("the last word of the gateway: it is going away", dict(goodbyes), {"8b": len(moving)})
        seconds = collections.Counter(int(left) for left, _ in moved)
        busiest = max(seconds.values())
        average = len(moving) / DRAIN
        print("  devices that moved in each second: "
              + " ".join(str(seconds[second]) for second in range(max(seconds) + 1)))
        self.say("no second had more than twice the average", busiest <= 2 * average, True)
        gaps = sorted(gap for _, gap in moved)
        print(f"  without a broker: half of them under {gaps[len(gaps) // 2] * 1000:.0f} ms, "
              f"the longest {gaps[-1] * 1000:.0f} ms")
        self.say("connected devices", self.groups()["active"], self.count)

        print("\nWhat a gateway knows about it")
        status = [PROGRAM, "status", self.folder / f"{GATEWAYS[0]}.sock"]
        print(subprocess.run(status, capture_output=True, text=True).stdout)


def main() -> int:
    if not PROGRAM.exists():
        print("build it first: cargo build --release")
        return 1
    # Each device takes two connections, and macOS only has 16,000 ports for them.
    usual = 5000 if platform.system() == "Darwin" else 10_000
    count = int(sys.argv[1]) if len(sys.argv) > 1 else usual
    _, most = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = 2 * count + 1000
    limit = wanted if most == resource.RLIM_INFINITY else min(wanted, most)
    resource.setrlimit(resource.RLIMIT_NOFILE, (limit, most))
    if limit < count + 1000:
        print(f"this system allows {limit} files, so there can be {limit - 1000} devices")
        return 1
    new = multiprocessing.get_context("spawn")
    brokers = []
    for name, port in BROKERS.items():
        questions, answers = new.Queue(), new.Queue()
        broker = new.Process(target=run_broker, args=(name, port, questions, answers), daemon=True)
        broker.start()
        brokers.append((broker, questions, answers))

    async def heard() -> dict[str, int]:
        total: dict[str, int] = {}
        for _, questions, answers in brokers:
            questions.put(None)
            total.update(await asyncio.get_running_loop().run_in_executor(None, answers.get))
        return total

    gateways = []
    with tempfile.TemporaryDirectory(prefix="limentin-") as folder:
        demo = Demo(Path(folder), count)
        try:
            time.sleep(1)
            for port in GATEWAYS:
                command = [PROGRAM, "run", Path(folder) / f"{port}.toml"]
                gateways.append(subprocess.Popen(command))
            time.sleep(2)
            asyncio.run(demo.play(heard))
        finally:
            for gateway in gateways:
                gateway.terminate()
            for gateway in gateways:
                gateway.wait()
            for broker, _, _ in brokers:
                broker.terminate()
    print("everything as it should be" if demo.good else "something is WRONG")
    return 0 if demo.good else 1


if __name__ == "__main__":
    sys.exit(main())
