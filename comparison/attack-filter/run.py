"""The tests that come with the OWASP rules, through a whole gateway.

  python3 comparison/attack-filter/run.py <folder of the rules> [start of a test's name]

The folder is a checkout of https://github.com/coreruleset/coreruleset in the version that
crates/waf/crs has. Needs PyYAML. Each difference has to be in `known.toml` with its reason.
"""

import asyncio
import base64
import collections
import json
import os
import pathlib
import re
import sys
import tomllib

import yaml

HERE = pathlib.Path(__file__).resolve().parent
GATEWAY = ("127.0.0.1", 18473)
BACKEND = ("127.0.0.1", 18474)
AT_ONCE = 16


def flat(value):
    if isinstance(value, list):
        return "".join(map(flat, value))
    text = "" if value is None else str(value)
    # The only template that the tests use.
    repeated = r'\{\{ *"([^"]*)" *\| *repeat (\d+) *\}\}'
    return re.sub(repeated, lambda found: found[1] * int(found[2]), text)


def octets(text):
    return text.encode("utf-8", "surrogateescape")


def read_tests(folder, start):
    """Each stage of a test is one request with what has to be found in it."""
    for file in sorted((folder / "tests/regression/tests").rglob("*.yaml")):
        for test in (yaml.safe_load(file.read_text()) or {}).get("tests", []):
            for number, stage in enumerate(test["stages"]):
                name = f"{file.stem}-{test['test_id']}" + (f"-{number}" if number else "")
                if name.startswith(start):
                    yield name, request(stage["input"]), stage.get("output", {})


def request(one):
    if "encoded_request" in one:
        return base64.b64decode(one["encoded_request"])
    headers = [(name, flat(value)) for name, value in (one.get("headers") or {}).items()]
    names = {name.lower() for name, _ in headers}
    body = octets(flat(one.get("data")))
    if one.get("autocomplete_headers", True):
        length = str(len(body)) if body else None
        for name, value in [("Connection", "close"), ("Content-Length", length)]:
            if value and name.lower() not in names:
                headers.append((name, value))
    line = f"{one.get('method', 'GET')} {flat(one.get('uri', '/'))} {one.get('version', 'HTTP/1.1')}"
    lines = [line, *(f"{name}: {value}" for name, value in headers)]
    return octets("\r\n".join(lines)) + b"\r\n\r\n" + body


def escaped(raw):
    """The same request with a target as browsers write it, or `None` if it is so already."""
    line, rest = raw.split(b"\r\n", 1)
    method, _, after = line.partition(b" ")
    target, _, version = after.rpartition(b" ")
    better = re.sub(rb'["<>{}|\\^`\x80-\xff]', lambda one: b"%%%02X" % one[0][0], target)
    return None if better == target else b" ".join([method, better, version]) + b"\r\n" + rest


async def read_request(reader):
    head = await reader.readuntil(b"\r\n\r\n")
    length = re.search(rb"(?i)\r\ncontent-length: *(\d+)", head)
    body = await reader.readexactly(int(length[1])) if length else b""
    if re.search(rb"(?i)\r\ntransfer-encoding: *chunked", head):
        while size := int((await reader.readline()).split(b";")[0], 16):
            body += (await reader.readexactly(size + 2))[:-2]
        await reader.readline()
    return head, body


async def answer(reader, writer):
    """The backend of the tests: `/reflect` answers what the request describes."""
    try:
        while True:
            head, body = await read_request(reader)
            status, headers, text = 200, {}, b"fine"
            if head.split(b" ")[1].startswith(b"/reflect"):
                try:
                    wanted = json.loads(body, strict=False)
                    status = wanted.get("status", 200)
                    headers = wanted.get("headers") or {}
                    text = octets(wanted.get("body", ""))
                    if "encodedBody" in wanted:
                        text = base64.b64decode(wanted["encodedBody"])
                except (ValueError, AttributeError):
                    status = 400
            names = {name.lower() for name in headers}
            if "content-type" not in names:
                headers["Content-Type"] = "text/html"
            headers = {k: v for k, v in headers.items() if k.lower() != "content-length"}
            lines = [f"HTTP/1.1 {status} X", *(f"{k}: {v}" for k, v in headers.items())]
            lines.append(f"Content-Length: {len(text)}")
            is_head = head.startswith(b"HEAD ")
            writer.write(octets("\r\n".join(lines)) + b"\r\n\r\n" + (b"" if is_head else text))
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()


async def send(raw):
    """The status, and the id under which the filter logs the request."""
    reader, writer = await asyncio.open_connection(*GATEWAY)
    try:
        writer.write(raw)
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 20)
        while head.startswith(b"HTTP/1.1 1"):
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 20)
    except (asyncio.IncompleteReadError, ConnectionError, TimeoutError):
        return "nothing", None
    finally:
        writer.close()
    seen = re.search(rb"(?i)\r\nx-seen: (\S+)", head)
    return head.split(b" ")[1].decode(), seen and seen[1].decode()


def wrong(wanted, status, findings, would_refuse):
    """What isn't as the test wants it, in one text, or nothing."""
    log = wanted.get("log", {})
    rules = {one["rule"] for one in findings or []}
    found = []
    if findings is None and (log or status != str(wanted.get("status"))):
        return f"the gateway answers {status} itself"
    if "status" in wanted and str(wanted["status"]) != status:
        found.append(f"status {status}, not {wanted['status']}")
    if would_refuse:
        # The rules that compare the sum aren't in the log, only what comes out of them.
        rules.add("959100" if any(rule.startswith("95") for rule in rules) else "949110")
    found += [f"misses {one}" for one in log.get("expect_ids", []) if str(one) not in rules]
    found += [f"finds {one}" for one in log.get("no_expect_ids", []) if str(one) in rules]
    # Texts of ModSecurity's log. Ours has the rule and the place in fields of their own.
    pattern = log.get("match_regex", "")
    places = {one["place"].lower() for one in findings or []}
    if pattern.startswith("Outbound Anomaly Score"):
        if not any(rule.startswith("95") for rule in rules):
            found.append("finds nothing in the answer")
    elif pattern.startswith("Inbound Anomaly Score"):
        if not would_refuse:
            found.append("wouldn't refuse it")
    elif rule := re.search(r"\b(9\d{5})\b", pattern):
        if rule[1] not in rules:
            found.append(f"misses {rule[1]}")
    elif place := re.search(r"(ARGS|REQUEST_HEADERS):([\w-]+)", pattern):
        kind = {"ARGS": "value", "REQUEST_HEADERS": "header"}[place[1]]
        if f"{kind}.{place[2]}".lower() not in places:
            found.append(f"doesn't name {place[0]}")
    elif pattern:
        found.append(f"another text than {pattern}")
    return ", ".join(found)


async def main():
    folder = pathlib.Path(sys.argv[1])
    tests = list(read_tests(folder, sys.argv[2] if len(sys.argv) > 2 else ""))
    known = tomllib.loads((HERE / "known.toml").read_text())["known"]
    backend = await asyncio.start_server(answer, *BACKEND, limit=2**22)
    program = os.environ.get("LIMENTIN", HERE.parents[1] / "target/release/limentin")
    pipe = asyncio.subprocess.PIPE
    gateway = await asyncio.create_subprocess_exec(
        program, "run", HERE / "limentin.toml", stdout=pipe, stderr=pipe, limit=2**24
    )
    logged = {}

    async def read_log(stream):
        while line := await stream.readline():
            if line.startswith(b"{"):
                if os.environ.get("SHOW"):
                    print(line.decode().strip())
                one = json.loads(line)
                logged[one["id"]] = one["findings"], one["would_refuse"]
            elif b"listening" not in line:
                print(line.decode().strip())

    logs = [asyncio.create_task(read_log(one)) for one in (gateway.stdout, gateway.stderr)]
    for _ in range(100):
        try:
            (await asyncio.open_connection(*GATEWAY))[1].close()
            break
        except ConnectionError:
            await asyncio.sleep(0.1)
    places = asyncio.Semaphore(AT_ONCE)

    async def one(raw):
        async with places:
            status, seen = await send(raw)
            better = escaped(raw)
            if status == "400" and not seen and better:
                return *await send(better), True
            return status, seen, False

    results = await asyncio.gather(*(one(raw) for _, raw, _ in tests))
    await asyncio.sleep(0.5)
    gateway.terminate()
    await gateway.wait()
    await asyncio.gather(*logs)
    backend.close()

    good, escapes, why, new = 0, 0, collections.Counter(), []
    for (name, _, wanted), (status, seen, is_escaped) in zip(tests, results):
        findings, would_refuse = logged.get(seen, ([], False)) if seen else (None, False)
        problem = wrong(wanted, status, findings, would_refuse)
        reason = next((n for n, k in enumerate(known) if name in k["tests"]), None)
        if not problem:
            good += 1
            escapes += is_escaped
            if reason is not None:
                new.append(f"{name}: is in known.toml, but passes")
        elif reason is None:
            new.append(f"{name}: {problem}")
        else:
            why[known[reason]["reason"]] += 1
    print(f"{len(tests)} requests: {good} as the tests want them, {sum(why.values())} others explained")
    print(f"  {escapes} of the first were refused for letters such as < in the address, which")
    print("  browsers write as %3C. They were sent once more like that.")
    for reason, number in why.most_common():
        print(f"  {number:4} {' '.join(reason.split())}")
    print(*new, sep="\n")
    sys.exit(bool(new))


asyncio.run(main())
