"""Stop with an error if a TCP port is held on any address of this machine.

Usage: python3 demos/check_ports.py PORT...

macOS lets a program take 127.0.0.1:PORT while another one, such as Docker, holds PORT on
all addresses, if SO_REUSEADDR is set. So here it is not set on macOS, and the test address is
"all addresses". The cost: a port released seconds ago can still count as held there, so a held
port gets half a minute to become free.
"""

from __future__ import annotations

import errno
import socket
import sys
import time

ALL_ADDRESSES = ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::"))
NO_SUCH_ADDRESS_FAMILY = (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL)


def problem(port: int) -> str | None:
    for family, address in ALL_ADDRESSES:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as test:
                if family == socket.AF_INET6:
                    test.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                if sys.platform == "linux":
                    test.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                test.bind((address, port))
                test.listen(1)
        except OSError as error:
            if error.errno not in NO_SUCH_ADDRESS_FAMILY:
                return f"port {port} can't be used: {error.strerror}"
    return None


def main() -> int:
    ports = [int(port) for port in sys.argv[1:]]
    start = time.monotonic()
    while problems := [text for port in ports if (text := problem(port))]:
        # As long as macOS remembers a closed connection. Linux lets us in at once.
        if sys.platform == "linux" or time.monotonic() - start > 35:
            break
        time.sleep(1)
    for text in problems:
        print(text, file=sys.stderr)
    if problems:
        print("Nothing was started.", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
