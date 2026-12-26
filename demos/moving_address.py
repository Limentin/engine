"""Two gateways with one address that moves, each on a computer of its own (network namespaces).

Needs Linux and root: `sudo python3 demos/moving_address.py [target/release/limentin]`. It makes
networks that only exist for it, and removes them at the end.
"""

import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
PROGRAM = Path(sys.argv[1] if len(sys.argv) > 1 else ENGINE / "target/release/limentin")
SHARED = ["192.0.2.10"]
HAS_IPV6 = Path("/proc/net/if_inet6").exists()
if HAS_IPV6:
    SHARED.append("2001:db8::10")
NETS = ["limentin-client", "limentin-a", "limentin-b"]
SWITCH = "limentin-switch"

CONFIG = """
[cluster]
secret_file = "FOLDER/secret"
silence_seconds = 1
members = [
  { name = "a", address = "192.0.2.1:7946" },
  { name = "b", address = "192.0.2.2:7946" },
]
addresses = [
  { address = "192.0.2.10/24", interface = "eth0" },
IPV6]

[admin]
socket = "FOLDER/${gateway.name}.api"

[[virtual_servers]]
name = "who"
listen = ["192.0.2.10:80"LISTEN]
rules = [{ answer = { text = "${gateway.name}" } }]
routes = [{ path = "/", pool = "nobody" }]

[[pools]]
name = "nobody"
servers = ["127.0.0.1:9"]
"""


def run(*command, check=True):
    done = subprocess.run(command, capture_output=True, text=True)
    if check and done.returncode != 0:
        sys.exit(f"{' '.join(command)}: {done.stderr}")
    return done.stdout


def inside(net, *command, **options):
    return run("ip", "netns", "exec", net, *command, **options)


def make_networks():
    for net in [SWITCH, *NETS]:
        run("ip", "netns", "add", net)
    inside(SWITCH, "ip", "link", "add", "switch", "type", "bridge")
    inside(SWITCH, "ip", "link", "set", "switch", "up")
    for number, net in enumerate(NETS):
        ends = ["type", "veth", "peer", "name", "eth0", "netns", net]
        inside(SWITCH, "ip", "link", "add", f"port{number}", *ends)
        inside(SWITCH, "ip", "link", "set", f"port{number}", "master", "switch", "up")
        inside(net, "ip", "link", "set", "lo", "up")
        inside(net, "ip", "link", "set", "eth0", "up")
        host = number if number else 9
        inside(net, "ip", "address", "add", f"192.0.2.{host}/24", "dev", "eth0")
        if HAS_IPV6:
            address = f"2001:db8::{host}/64"
            inside(net, "ip", "address", "add", address, "dev", "eth0", "nodad")


def remove_networks():
    for net in [*NETS, SWITCH]:
        run("ip", "netns", "delete", net, check=False)


def ask(address):
    """Who answers there, or nothing."""
    host = f"[{address}]" if ":" in address else address
    command = ["curl", "-s", "--noproxy", "*", "--max-time", "0.3", f"http://{host}/"]
    return inside(NETS[0], *command, check=False)


def wait_for(name, what):
    start = last = time.monotonic()
    for address in SHARED:
        while (who := ask(address)) != name:
            now = time.monotonic()
            if who:
                last = now
            if now - start > 10:
                sys.exit(f"{what}: {address} is not at {name}: {holders()}")
    print(f"  {what}: nobody answered for {time.monotonic() - last:.1f} s, then {name}")


def holders():
    found = {}
    for net in NETS[1:]:
        addresses = inside(net, "ip", "-o", "address", "show", "dev", "eth0")
        found[net] = [one for one in SHARED if f" {one}/" in addresses]
    return found


def expect(what, good):
    print(f"  {'ok' if good else 'WRONG'}: {what}")
    if not good:
        sys.exit(1)


def main():
    folder = Path(tempfile.mkdtemp(prefix="limentin-"))
    (folder / "secret").write_text("0123456789abcdef" * 2)
    config = folder / "gateway.toml"
    ipv6 = '  { address = "2001:db8::10/64", interface = "eth0" },\n'
    text = CONFIG.replace("FOLDER", str(folder)).replace("IPV6", ipv6 if HAS_IPV6 else "")
    text = text.replace("LISTEN", ', "[2001:db8::10]:80"' if HAS_IPV6 else "")
    config.write_text(text)
    if not HAS_IPV6:
        print("  this computer has no IPv6, so only IPv4 is tried")
    programs = {}

    def start(name):
        log = open(folder / f"{name}.log", "a")
        net = ["ip", "netns", "exec", f"limentin-{name}"]
        command = [*net, PROGRAM, "run", config, "--name", name]
        programs[name] = subprocess.Popen(command, stderr=log)

    remove_networks()
    make_networks()
    try:
        start("a")
        start("b")
        wait_for("a", "at the start")
        expect("only one has them", not holders()["limentin-b"])

        programs["a"].send_signal(signal.SIGKILL)
        wait_for("b", "a was killed")
        time.sleep(3)
        expect("the system took them from a", not holders()["limentin-a"])

        start("a")
        time.sleep(3)
        expect("they stay when a is back", ask("192.0.2.10") == "b")
        expect("only one has them", not holders()["limentin-a"])

        programs["b"].send_signal(signal.SIGTERM)
        wait_for("a", "b was stopped, and first told its clients")
        programs["b"].wait()
        start("b")

        # Nobody else may see that the program is replaced.
        time.sleep(1.5)
        socket = str(folder / "a.api")
        inside("limentin-a", str(PROGRAM), "upgrade", socket)
        end = time.monotonic() + 4
        answers = set()
        while time.monotonic() < end:
            answers |= {ask(address) for address in SHARED}
        expect(f"they stay while a is replaced by a new process: {answers}", answers == {"a"})

        run("ip", "-n", SWITCH, "link", "set", "port1", "down")
        wait_for("b", "the cable of a was cut")
        run("ip", "-n", SWITCH, "link", "set", "port1", "up")
        time.sleep(5)
        owners = [net for net, all_of in holders().items() if all_of]
        expect(f"only one keeps them: {owners}", len(owners) == 1)
        name = owners[0].removeprefix("limentin-")
        expect("and that one answers", all(ask(one) == name for one in SHARED))
    except SystemExit:
        for name in "ab":
            print(f"--- {name}\n{(folder / f'{name}.log').read_text()}")
        raise
    finally:
        for name in programs:
            ids = run("ip", "netns", "pids", f"limentin-{name}", check=False).split()
            for one in ids:
                os.kill(int(one), signal.SIGTERM)
        time.sleep(0.5)
        remove_networks()
        for file in folder.iterdir():
            file.unlink()
        folder.rmdir()


if __name__ == "__main__":
    main()
