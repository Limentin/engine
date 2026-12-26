"""Step 3: chats and gRPC calls go on while the certificate of their address is replaced.

Usage: python3 demos/step_3.py [CHATS]

One virtual server with TLS, a WebSocket chat and a gRPC service behind it. Many chats and gRPC
streams stay open, short calls keep coming, and the files of the certificate are replaced under
all of them. Then it says whether anything broke, and which certificate a new client gets. With
h2spec on the PATH, it also runs the HTTP/2 conformance tests.

The first run makes a Python environment in target/demo with the libraries that it needs.
"""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
ENVIRONMENT = ENGINE / "target/demo"
LIBRARIES = ["cryptography>=45", "grpcio>=1.70", "websockets>=15"]
WEB, CHAT, GRPC = 18473, 18474, 18475
HOST = "shop.test"
# h2spec sends its broken frames here, without TLS, to the same virtual server.
PLAIN = 18476

CONFIG = """\
[[certificates]]
name = "shop"
certificate = "{folder}/shop.pem"
key = "{folder}/shop.key"

[[listeners]]
address = "127.0.0.1:{web}"
tls = {{ certificates = ["shop"] }}

[[listeners]]
address = "127.0.0.1:{plain}"
http2 = true

[[virtual_servers]]
name = "shop"
listen = ["127.0.0.1:{web}", "127.0.0.1:{plain}"]
routes = [
  {{ path = "/", pool = "chat" }},
  {{ path = "/shop.Orders", pool = "grpc" }},
]

[[pools]]
name = "chat"
servers = ["127.0.0.1:{chat}"]

[[pools]]
name = "grpc"
servers = ["127.0.0.1:{grpc}"]
http2 = true

[admin]
socket = "{folder}/api"
"""


class Authority:
    """Signs certificates for the shop, and writes them where the gateway looks."""

    def __init__(self, folder: Path) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec

        self.folder = folder
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name.from_rfc4514_string("CN=Demo authority")
        own = self.sign(self.name, self.key.public_key(), authority=True)
        self.pem = self.text(own)

    @staticmethod
    def text(certificate) -> bytes:
        from cryptography.hazmat.primitives.serialization import Encoding

        return certificate.public_bytes(Encoding.PEM)

    def sign(self, name, public_key, *, authority: bool):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes

        now = datetime.datetime.now(datetime.UTC)
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(self.name)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=authority, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                critical=False,
            )
        )
        if authority:
            usage = dict.fromkeys(
                (
                    "digital_signature content_commitment key_encipherment data_encipherment "
                    "key_agreement key_cert_sign crl_sign encipher_only decipher_only"
                ).split(),
                False,
            )
            usage["key_cert_sign"] = True
            builder = builder.add_extension(x509.KeyUsage(**usage), critical=True)
        else:
            hosts = x509.SubjectAlternativeName([x509.DNSName(HOST)])
            builder = builder.add_extension(hosts, critical=False)
        return builder.sign(self.key, hashes.SHA256())

    def replace(self) -> str:
        """Returns the serial number of the new certificate."""
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
        )

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name.from_rfc4514_string(f"CN={HOST}")
        certificate = self.sign(name, key.public_key(), authority=False)
        private = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        (self.folder / "shop.key").write_bytes(private)
        (self.folder / "shop.pem").write_bytes(self.text(certificate))
        return f"{certificate.serial_number:X}"


def orders():
    """The gRPC service, without a .proto file: every message is just bytes."""
    import grpc

    async def confirm(request: bytes, _context) -> bytes:
        return b"confirmed " + request

    async def follow(messages, _context):
        async for message in messages:
            yield b"seen " + message

    handlers = {
        "Confirm": grpc.unary_unary_rpc_method_handler(confirm),
        "Follow": grpc.stream_stream_rpc_method_handler(follow),
    }
    return grpc.method_handlers_generic_handler("shop.Orders", handlers)


class Demo:
    def __init__(self, folder: Path, chats: int) -> None:
        self.folder = folder
        self.chats = chats
        self.authority = Authority(folder)
        self.done = asyncio.Event()
        self.counts = {"chat messages": 0, "stream messages": 0, "short calls": 0}
        self.trust = ssl.create_default_context(cadata=self.authority.pem.decode())
        self.gateway: subprocess.Popen[bytes] | None = None

    async def chat(self, number: int) -> None:
        import websockets

        # The server behind it is Python, and macOS lets no more than 128 wait for it.
        await asyncio.sleep(number // 25 * 0.1)
        address = f"wss://{HOST}:{WEB}/chat"
        async with websockets.connect(
            address, host="127.0.0.1", port=WEB, ssl=self.trust, proxy=None
        ) as chat:
            while not self.done.is_set():
                text = f"{number}: {self.counts['chat messages']}"
                await chat.send(text)
                assert await chat.recv() == text
                self.counts["chat messages"] += 1
                await asyncio.sleep(0.05)

    async def stream(self, channel) -> None:
        call = channel.stream_stream("/shop.Orders/Follow")()
        while not self.done.is_set():
            await call.write(b"order")
            assert await call.read() == b"seen order"
            self.counts["stream messages"] += 1
            await asyncio.sleep(0.05)
        await call.done_writing()
        assert (await call.code()).name == "OK"

    async def calls(self, channel) -> None:
        while not self.done.is_set():
            assert await channel.unary_unary("/shop.Orders/Confirm")(b"7") == b"confirmed 7"
            self.counts["short calls"] += 1

    async def serial(self) -> str:
        """Which certificate somebody new gets."""
        from cryptography import x509

        _, writer = await asyncio.open_connection(
            "127.0.0.1", WEB, ssl=self.trust, server_hostname=HOST
        )
        raw = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        writer.close()
        return f"{x509.load_der_x509_certificate(raw).serial_number:X}"

    async def run(self) -> bool:
        import grpc
        import websockets

        async def echo(chat) -> None:
            async for message in chat:
                await chat.send(message)

        service = grpc.aio.server()
        service.add_generic_rpc_handlers((orders(),))
        service.add_insecure_port(f"127.0.0.1:{GRPC}")
        await service.start()
        first = self.authority.replace()
        config = self.folder / "gateway.toml"
        config.write_text(
            CONFIG.format(folder=self.folder, web=WEB, plain=PLAIN, chat=CHAT, grpc=GRPC)
        )
        async with websockets.serve(echo, "127.0.0.1", CHAT):
            self.gateway = subprocess.Popen([PROGRAM, "run", config])
            for _ in range(100):
                try:
                    if await self.serial() == first:
                        break
                except OSError:
                    await asyncio.sleep(0.05)
            good = await self.load(first)
            conforms = await self.conformance()
            self.gateway.terminate()
            stopped = await asyncio.to_thread(self.gateway.wait, 20) == 0
        await service.stop(1)
        return good and conforms and stopped

    async def load(self, first: str) -> bool:
        import grpc

        channel = grpc.aio.secure_channel(
            f"127.0.0.1:{WEB}",
            grpc.ssl_channel_credentials(self.authority.pem),
            [("grpc.ssl_target_name_override", HOST), ("grpc.enable_http_proxy", 0)],
        )
        work = [self.chat(number) for number in range(self.chats)]
        work += [self.stream(channel) for _ in range(20)] + [self.calls(channel)]
        tasks = [asyncio.create_task(one) for one in work]
        await asyncio.sleep(2)
        before = dict(self.counts)
        second = self.authority.replace()
        start = time.monotonic()
        while (seen := await self.serial()) == first and time.monotonic() - start < 15:
            await asyncio.sleep(0.1)
        print(f"\nReplaced the files. New clients saw it after {time.monotonic() - start:.1f} s")
        await asyncio.sleep(2)
        after = {name: count - before[name] for name, count in self.counts.items()}
        self.done.set()
        broken = [end for end in await asyncio.gather(*tasks, return_exceptions=True) if end]
        await channel.close()

        status = subprocess.run(
            [PROGRAM, "status", self.folder / "api"], capture_output=True, text=True, check=True
        )
        print("\n" + status.stdout)
        print(f"{self.chats} chats and 20 gRPC streams were open all the time.")
        print(f"In total: {json.dumps(self.counts)}")
        print(f"Since the files were replaced: {json.dumps(after)}")
        print(f"Broken: {len(broken)} {broken[:3] or ''}")
        return not broken and seen == second and all(after.values())

    async def conformance(self) -> bool:
        program = shutil.which("h2spec")
        if not program:
            print("The HTTP/2 conformance tests were left out: h2spec is not on the PATH.")
            return True
        run = await asyncio.create_subprocess_exec(
            program, "-p", str(PLAIN), stdout=asyncio.subprocess.PIPE
        )
        report = (await run.communicate())[0].decode()
        failed = [line.strip() for line in report.splitlines() if "×" in line]
        print("HTTP/2 conformance: " + report.strip().splitlines()[-1])
        # The address speaks HTTP/1 too, so what isn't HTTP/2 from the start gets an HTTP/1 answer.
        return all("invalid connection preface" in line for line in failed)


def main() -> int:
    python = ENVIRONMENT / "bin/python"
    if Path(sys.prefix) != ENVIRONMENT:
        if sys.version_info < (3, 11):
            print("Python 3.11 or newer is needed")
            return 1
        ready = ENVIRONMENT / "ready"
        if not ready.exists():
            subprocess.run([sys.executable, "-m", "venv", "--clear", ENVIRONMENT], check=True)
            subprocess.run([python, "-m", "pip", "install", "--quiet", *LIBRARIES], check=True)
            ready.touch()
        os.execv(python, [str(python), *sys.argv])
    ports = [str(port) for port in (WEB, CHAT, GRPC, PLAIN)]
    if subprocess.run([sys.executable, ENGINE / "demos/check_ports.py", *ports]).returncode:
        return 1
    subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=ENGINE, check=True)

    async def run() -> bool:
        with tempfile.TemporaryDirectory() as folder:
            demo = Demo(Path(folder), int(sys.argv[1]) if len(sys.argv) > 1 else 200)
            try:
                return await demo.run()
            finally:
                if demo.gateway:
                    demo.gateway.kill()
                    demo.gateway.wait()

    good = asyncio.run(run())
    print("Passed." if good else "Not passed.")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
