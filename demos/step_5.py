"""Step 5: PostgreSQL over TLS and a DNS server behind the gateway, while servers stop.

Usage: python3 demos/step_5.py

Two real PostgreSQL servers and two DNS servers get new sessions all the time. Then one of each is
stopped at once, without a warning. Nobody who comes after that may be lost.

PostgreSQL itself runs without TLS here: the gateway has the certificate, and psql checks it. The
DNS servers are dnsmasq, or a few lines of Python where that is not installed.
"""

from __future__ import annotations

import collections
import glob
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = ENGINE / "target/release/limentin"
DATABASE, FIRST, SECOND = 18473, 18474, 18475
DNS, DNS_FIRST, DNS_SECOND = 18476, 18478, 18479
HOST = "db.test"

CONFIG = f"""\
[[certificates]]
name = "db"
certificate = "{{folder}}/tls/db.pem"
key = "{{folder}}/tls/db.key"

[[listeners]]
address = "127.0.0.1:{DATABASE}"
tls = {{ certificates = ["db"] }}

[[streams]]
name = "database"
listen = "127.0.0.1:{DATABASE}"
start_tls = "postgres"
pool = "postgres"

[[streams]]
name = "names"
protocol = "udp"
listen = "127.0.0.1:{DNS}"
answers = 1
answer_timeout_ms = 300
pool = "dns"

# Asks for TLS like a client. A server that lives says N, because it has none.
[[pools]]
name = "postgres"
servers = ["127.0.0.1:{FIRST}", "127.0.0.1:{SECOND}"]
health = {{ send = "hex:0000000804d2162f", expect = "N", interval_seconds = 1 }}

[[pools]]
name = "dns"
servers = ["127.0.0.1:{DNS_FIRST}", "127.0.0.1:{DNS_SECOND}"]
health = {{ dns = "shop.test", interval_seconds = 1 }}

[admin]
socket = "{{folder}}/api"
"""

SMALL_DNS = """
import socket, sys
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("127.0.0.1", int(sys.argv[1])))
while True:
    question, client = server.recvfrom(4096)
    record = bytes.fromhex("c00c00010001000000000004") + bytes([10, 0, 0, int(sys.argv[2])])
    end = question.index(b"\\0", 12) + 5
    head = question[:2] + bytes.fromhex("8580") + question[4:6] + bytes.fromhex("000100000000")
    server.sendto(head + question[12:end] + record, client)
"""


def find(name: str) -> str | None:
    """The newest PostgreSQL. A package of only its clients has some of the programs too."""
    folders = ["/usr/lib/postgresql/*/bin", "/opt/homebrew/opt/postgresql*/bin"]
    folders += ["/usr/local/opt/postgresql*/bin"]
    servers = [path for folder in folders for path in sorted(glob.glob(f"{folder}/postgres"))]
    server = servers[-1] if servers else shutil.which("postgres")
    path = Path(server).with_name(name) if server else None
    return str(path) if path and path.exists() else None


class Postgres:
    """A new database in the folder that knows its own name."""

    def __init__(self, folder: Path, name: str, port: int) -> None:
        self.data, self.port = folder / name, port
        # PostgreSQL refuses to run as root.
        self.user = "postgres" if os.geteuid() == 0 else None
        self.data.mkdir()
        if self.user:
            shutil.chown(self.data, self.user)
        self.run("initdb", "-A", "trust", "-U", "demo", "--no-sync")
        options = f"-p {port} -c listen_addresses=127.0.0.1 -c unix_socket_directories=''"
        self.run("pg_ctl", "-w", "-l", str(self.data / "log"), "-o", options, "start")
        text = f"create table who as select '{name}' as name"
        psql(f"host=127.0.0.1 port={port} sslmode=disable", text)

    def run(self, program: str, *arguments: str) -> None:
        command = [find(program), "-D", self.data, *arguments]
        subprocess.run(
            command, user=self.user, check=True, stdout=subprocess.DEVNULL, cwd=self.data
        )

    def stop(self) -> None:
        self.run("pg_ctl", "-m", "immediate", "stop")


def psql(where: str, text: str) -> subprocess.CompletedProcess[str]:
    command = [find("psql"), f"{where} user=demo dbname=postgres connect_timeout=10"]
    command += ["-X", "-A", "-t", "-c", text]
    return subprocess.run(command, capture_output=True, text=True)


def start_dns(folder: Path, port: int, number: int) -> subprocess.Popen[bytes]:
    program = shutil.which("dnsmasq")
    if program:
        command = [program, "--keep-in-foreground", "--conf-file=/dev/null", "--no-resolv"]
        command += ["--no-hosts", f"--port={port}", "--listen-address=127.0.0.1"]
        command += ["--bind-interfaces", f"--address=/shop.test/10.0.0.{number}"]
        command += [f"--pid-file={folder}/dns-{number}"]
    else:
        command = [sys.executable, "-c", SMALL_DNS, str(port), str(number)]
    return subprocess.Popen(command, stderr=subprocess.DEVNULL)


def ask_dns(number: int) -> str:
    """One question for shop.test, from a new port, and never a second time."""
    name = b"\4shop\4test\0"
    question = number.to_bytes(2) + bytes.fromhex("01000001000000000000") + name + b"\0\1\0\1"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.connect(("127.0.0.1", DNS))
        client.send(question)
        answer = client.recv(4096)
    assert answer[:2] == question[:2]
    return socket.inet_ntoa(answer[-4:])


class Clients:
    """Opens sessions until it has to stop, and remembers when each one began."""

    def __init__(self) -> None:
        self.done = threading.Event()
        self.ends: list[tuple[float, str, str | None]] = []
        self.threads: list[threading.Thread] = []

    def start(self, count: int, ask) -> None:
        def again_and_again(first: int) -> None:
            number = first
            while not self.done.is_set():
                start = time.monotonic()
                try:
                    self.ends.append((start, ask(number % 65_536), None))
                except (OSError, RuntimeError) as error:
                    self.ends.append((start, "", str(error)))
                number += count

        for first in range(count):
            self.threads.append(threading.Thread(target=again_and_again, args=(first,)))
            self.threads[-1].start()

    def stop(self) -> None:
        self.done.set()
        for thread in self.threads:
            thread.join()

    def tell(self, name: str, stop: tuple[float, float]) -> bool:
        began, stopped = stop
        parts = {
            "before": [end for end in self.ends if end[0] < began],
            "while it stopped": [end for end in self.ends if began <= end[0] < stopped],
            "after": [end for end in self.ends if end[0] >= stopped],
        }
        for part, ends in parts.items():
            servers = collections.Counter(server for _, server, error in ends if not error)
            lost = [error for _, _, error in ends if error]
            print(f"{name}, sessions begun {part}: {len(ends)}, lost {len(lost)}, {dict(servers)}")
            for error in sorted(set(lost)):
                print(f"    {error.strip()}")
        after = parts["after"]
        both = len({server for _, server, error in parts["before"] if not error}) == 2
        return both and len(after) > 20 and not any(error for _, _, error in after)


def demo(folder: Path, databases: list[Postgres], names: list[subprocess.Popen[bytes]]) -> bool:
    where = f"host={HOST} hostaddr=127.0.0.1 port={DATABASE}"
    checked = f"{where} sslmode=verify-full sslrootcert={folder}/tls/authority.pem"
    good = []

    def ask_database(_: int) -> str:
        answer = psql(checked, "select name from who")
        if answer.returncode:
            raise RuntimeError(answer.stderr)
        return answer.stdout.strip()

    sql, dns = Clients(), Clients()
    if databases:
        answer = psql(f"{where} sslmode=disable", "select 1")
        print(f"psql without TLS: {answer.stderr.strip()}\n")
        good.append(answer.returncode != 0)
        sql.start(6, ask_database)
    dns.start(6, ask_dns)
    time.sleep(3)

    start = time.monotonic()
    names[0].kill()
    names[0].wait()
    dns_stop = (start, time.monotonic())
    if databases:
        start = time.monotonic()
        databases[0].stop()
        sql_stop = (start, time.monotonic())
    time.sleep(4)
    dns.stop()
    sql.stop()
    good.append(dns.tell("DNS", dns_stop))
    if databases:
        good.append(sql.tell("PostgreSQL", sql_stop))
    status = [PROGRAM, "status", folder / "api"]
    print("\n" + subprocess.run(status, capture_output=True, text=True, check=True).stdout)
    return all(good)


def main() -> int:
    if not PROGRAM.exists():
        print("Build it first: cargo build --release", file=sys.stderr)
        return 1
    ports = [DATABASE, FIRST, SECOND, DNS, DNS_FIRST, DNS_SECOND]
    check = [sys.executable, ENGINE / "demos/check_ports.py", *map(str, ports)]
    if subprocess.run(check).returncode:
        return 1
    has_postgres = all(find(name) for name in ("initdb", "pg_ctl", "psql"))
    if not has_postgres:
        print("PostgreSQL is not installed, so only DNS is shown.")
    if not shutil.which("dnsmasq"):
        print("dnsmasq is not installed, so the DNS servers are a few lines of Python.")
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        folder.chmod(0o755)
        for arguments in (["create", folder / "tls", "--classic"], ["sign", folder / "tls", "db", HOST]):
            command = [PROGRAM, "authority", *arguments]
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        (folder / "gateway.toml").write_text(CONFIG.replace("{folder}", name))
        running: list[subprocess.Popen[bytes]] = []
        databases: list[Postgres] = []
        try:
            running += [start_dns(folder, DNS_FIRST, 1), start_dns(folder, DNS_SECOND, 2)]
            if has_postgres:
                databases.append(Postgres(folder, "first", FIRST))
                databases.append(Postgres(folder, "second", SECOND))
            log = (folder / "log").open("wb")
            command = [PROGRAM, "run", folder / "gateway.toml"]
            running.append(subprocess.Popen(command, stderr=log))
            time.sleep(1.5)
            good = demo(folder, databases, running)
        finally:
            for one in reversed(running):
                one.terminate()
                one.wait(40)
            for database in databases[1:]:
                database.stop()
    print("Passed." if good else "Not passed.")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
