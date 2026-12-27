"""Two sites with PHP, asked through NGINX and through Limentin with the imported config.

Usage: python3 comparison/php/run.py [--program PATH]
Needs nginx and php-fpm. Without a name for it in PHP_FPM, it is the newest one in the PATH.

Everything that is different needs its reason in `known.toml`.
"""

from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROGRAM = HERE.parent.parent / "target/release/limentin"
OLD, NEW = 18480, 18481
ECHO = (HERE / "echo.php").read_text()
SITES = {
    "blog/index.php": ECHO,
    "blog/wp-login.php": ECHO,
    "blog/wp-admin/index.php": ECHO,
    "blog/wp-admin/admin-ajax.php": ECHO,
    "blog/wp-content/uploads/evil.php": ECHO,
    "blog/broken.php": '<?php throw new Exception("broken");',
    "blog/404.html": "<h1>not here</h1>\n",
    "blog/robots.txt": "User-agent: *\n",
    "blog/.htaccess": "hidden\n",
    "blog/wp-content/style.css": "body { color: red }\n",
    "blog/wp-content/uploads/a.png": "a picture\n",
    "blog/wp-includes/a.js": "var a = 1; // and enough of it to be packed\n",
    "app/public/index.php": ECHO,
    "app/public/other.php": ECHO,
    "app/public/build/x.json": "{}\n",
    "private/report.txt": "only for some\n",
}
PHP = """\
[global]
error_log = {folder}/run/php.log
daemonize = no
[www]
listen = {folder}/run/php.sock
listen.mode = 0666
{user}
pm = static
pm.max_children = 4
"""


def php() -> str | None:
    """The program that runs scripts, under the name that this system has for it."""
    if name := os.environ.get("PHP_FPM"):
        return name
    names = {
        file.name
        for folder in os.environ.get("PATH", "").split(os.pathsep)
        for file in Path(folder).glob("php-fpm*")
    }
    return max(names, default=None)


def build(folder: Path) -> None:
    for name, text in SITES.items():
        file = folder / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)
    (folder / "run").mkdir()
    # The servers have users of their own.
    folder.chmod(0o755)
    is_root = os.geteuid() == 0
    user = "user = nobody\ngroup = nogroup" if is_root else ""
    (folder / "fpm.conf").write_text(PHP.format(folder=folder, user=user))
    for name in ("nginx.conf", "php.conf"):
        (folder / name).write_text((HERE / name).read_text().replace("FOLDER", str(folder)))


def wait_for(*places: tuple[str, int] | str) -> None:
    for place in places:
        family = socket.AF_UNIX if isinstance(place, str) else socket.AF_INET
        for _ in range(100):
            with socket.socket(family) as probe:
                if probe.connect_ex(place) == 0:
                    break
            time.sleep(0.05)
        else:
            sys.exit(f"nobody listens on {place}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--program", type=Path, default=PROGRAM)
    program = parser.parse_args().program.resolve()
    fpm = php()
    if not shutil.which("nginx") or not fpm:
        sys.exit("this needs nginx and php-fpm")
    running: list[subprocess.Popen[bytes]] = []
    with tempfile.TemporaryDirectory(dir="/tmp") as place:
        folder = Path(place)
        build(folder)
        config = folder / "limentin.toml"
        subprocess.run(
            [program, "import", folder / "nginx.conf", config, "--port", f"{OLD}={NEW}"], check=True
        )
        logs = (folder / "run/out.log").open("wb")
        try:
            for command in (
                [fpm, "-y", folder / "fpm.conf"],
                ["nginx", "-c", folder / "nginx.conf", "-g", "daemon off;"],
                [program, "run", config],
            ):
                running.append(subprocess.Popen(command, stdout=logs, stderr=logs))
            wait_for(f"{folder}/run/php.sock", ("127.0.0.1", OLD), ("127.0.0.1", NEW))
            old, new = (f"http://127.0.0.1:{port}" for port in (OLD, NEW))
            known = ["--known", HERE / "known.toml"]
            command = [program, "compare", old, new, HERE / "requests.txt", *known]
            return subprocess.run(command, check=False).returncode
        finally:
            for process in reversed(running):
                process.terminate()
                process.wait()


if __name__ == "__main__":
    sys.exit(main())
