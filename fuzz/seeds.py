#!/usr/bin/env python3
"""Writes inputs to start from, and the words of each language: fuzz/seeds.py <folder>.

A made-up packet that is nearly right gets much further than noise.
"""

import json
import re
import struct
import subprocess
import sys
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
CUT = b"\x07\x00"


def two(first: bytes, second: bytes) -> bytes:
  """As `pieces::two` reads it."""
  return struct.pack("!H", len(first)) + first + second


def configs() -> list[bytes]:
  pages = [page.read_text() for page in (ENGINE / "guide").glob("*.md")]
  blocks = [block for page in pages for block in re.findall(r"```toml\n(.*?)```", page, re.S)]
  whole = [file.read_text() for file in (ENGINE / "crates/templates/src").glob("**/*.toml")]
  return [text.encode() for text in blocks + whole + [(ENGINE / "comparison/limentin.toml").read_text()]]


def conditions() -> list[bytes]:
  found = [text for config in configs() for text in re.findall(rb'(?:when|by|redirect)\s*=\s*"([^"]*)"', config)]
  return [two(text, b"") for text in dict.fromkeys(found)]


def requests() -> list[bytes]:
  return [
    b"GET\n/a%2fb//c/../d?x=1&y=%27+or+1=1--\nhost: shop.example:80\rrange: bytes=0-4,9-,-3\rif-range: \"a\"\n\x01\x00",
    b"POST\nhttps://Shop.Example./%61dmin\nhost: shop.example\rcontent-type: application/x-www-form-urlencoded\r"
    b"content-length: 7\ra: b\na=<script>alert(1)</script>&b=../../etc/passwd",
    b"POST\n/upload\nhost: a\rcontent-type: multipart/form-data; boundary=x\n--x\r\nContent-Disposition: form-data; "
    b"name=\"f\"; filename=\"a.php\"\r\nContent-Type: text/plain\r\n\r\n<?php eval($_GET[1]);\r\n--x--\r\n",
    b"PUT\n/api\nhost: a\rcontent-type: application/json\rcookie: a=b; c=d\n{\"a\": [1, {\"b\": \"${jndi:ldap://x}\"}]}",
    b"POST\n/x\nhost: a\rcontent-type: text/xml\n<?xml version=\"1.0\"?><a b=\"c\">d<!-- e --></a>",
    b"CONNECT\nbackend.example:443\nhost: backend.example:443\n",
    b"OPTIONS\n*\nhost: [::1]:8443\rif-modified-since: Sun, 06 Nov 1994 08:49:37 GMT\rif-none-match: W/\"a\", *\n",
  ]


def names() -> list[bytes]:
  sign = b"\r\n\r\n\0\r\nQUIT\n"
  link = b"\xea\x00\x17\x01vpce-08d2bf15fac5001c9"
  four = bytes([192, 0, 2, 1, 192, 0, 2, 2]) + struct.pack("!HH", 4000, 443) + link
  six = bytes(range(32)) + struct.pack("!HH", 4000, 443)
  return [CUT + said for said in (
    b"PROXY TCP4 192.0.2.1 192.0.2.2 4000 443\r\nGET /",
    b"PROXY TCP6 2001:db8::1 2001:db8::2 4000 443\r\n",
    b"PROXY UNKNOWN\r\n",
    sign + b"\x21\x11" + struct.pack("!H", len(four)) + four + b"GET /",
    sign + b"\x21\x21" + struct.pack("!H", len(six)) + six,
    sign + b"\x20\x00\x00\x00",
  )]


def socks() -> list[bytes]:
  name = b"\x05\x01\x00\x03\x0bexample.com\x01\xbb"
  return [
    b"\x07\x01\x05\x01\x00" + name,
    b"\x07\x00\x05\x02\x00\x02\x01\x04user\x04word" + name,
    b"\x07\x01\x05\x01\x00\x05\x01\x00\x01\xc0\x00\x02\x01\x00\x50",
    b"\x07\x01\x05\x01\x00\x05\x03\x00\x04" + bytes(16) + b"\x00\x50",
    CUT + b"/.well-known/masque/udp/192.0.2.6/443/",
    CUT + b"[2001:db8::1]:443",
  ]


def mqtt() -> list[bytes]:
  def packet(first: int, body: bytes) -> bytes:
    return bytes([first, len(body)]) + body

  def text(said: bytes) -> bytes:
    return struct.pack("!H", len(said)) + said

  old = packet(0x10, text(b"MQTT") + b"\x04\xc2\x00\x3c" + text(b"dev") + text(b"user") + text(b"word"))
  new = packet(0x10, text(b"MQTT") + b"\x05\x02\x00\x3c\x05\x11\x00\x00\x00\x0a" + text(b"dev"))
  will = packet(0x10, text(b"MQTT") + b"\x04\x2e\x00\x3c" + text(b"dev") + text(b"a/x/b") + text(b"gone"))
  says = packet(0x30, text(b"a/x/b") + b"hello") + packet(0x32, text(b"c/1") + b"\x00\x01hi")
  asks = packet(0x82, b"\x00\x02" + text(b"a/#") + b"\x01") + packet(0xA2, b"\x00\x03" + text(b"a/#"))
  says5 = packet(0x30, text(b"a/x/b") + b"\x03\x23\x00\x01hello") + packet(0x30, text(b"") + b"\x03\x23\x00\x01again")
  asks5 = packet(0x82, b"\x00\x02\x02\x0b\x05" + text(b"a/#") + b"\x01")
  end = packet(0xC0, b"") + packet(0xE0, b"")
  broker = packet(0x20, b"\x00\x00") + packet(0x90, b"\x00\x02\x01") + packet(0x40, b"\x00\x01") + packet(0x30, text(b"a/x") + b"1")
  broker5 = packet(0x20, b"\x00\x00\x03\x22\x00\x0a") + packet(0x90, b"\x00\x02\x00\x01") + packet(0x30, text(b"a/x") + b"\x001")
  return [
    b"\x05\x01" + two(old + says + asks + end, broker),
    b"\x05\x00" + two(new + says5 + asks5 + end, broker5),
    b"\xff\x02" + two(will + says + end, broker),
  ]


def dns_question(rtype: int = 1, extra: bytes = b"") -> bytes:
  head = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 1 if extra else 0)
  return head + b"\x03www\x07example\x03com\x00" + struct.pack("!HH", rtype, 1) + extra


def dns() -> list[bytes]:
  subnet = b"\x00\x08\x00\x07\x00\x01\x18\x00\xc0\x00\x02"
  extra = b"\x00\x00\x29\x04\xd0\x00\x00\x80\x00" + struct.pack("!H", len(subnet)) + subnet
  return [dns_question(), dns_question(65), dns_question(28, extra), dns_question(255)]


def dns_answers() -> list[bytes]:
  question = dns_question()
  owner = b"\xc0\x0c"
  body = question[12:]
  records = owner + struct.pack("!HHIH", 5, 1, 60, 6) + b"\x03cdn\xc0\x10"
  records += b"\xc0\x2d" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 1])
  mail = b"\x03\x6e\x73\x31\xc0\x10\x04mail\xc0\x10" + struct.pack("!IIIII", 1, 2, 3, 4, 300)
  nothing = b"\xc0\x10" + struct.pack("!HHIH", 6, 1, 60, len(mail)) + mail
  return [
    two(question, struct.pack("!HHHHHH", 7, 0x8180, 1, 2, 0, 0) + body + records),
    two(question, struct.pack("!HHHHHH", 7, 0x8183, 1, 0, 1, 0) + body + nothing),
  ]


SDP = b"""v=0\r\no=- 46117 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\na=ice-lite\r
m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:abcd\r\na=ice-pwd:0123456789012345678901\r
a=rtpmap:111 opus/48000/2\r\na=candidate:1 1 udp 2130706431 127.0.0.1 9 typ host\r\na=end-of-candidates\r\n"""


def calls() -> list[bytes]:
  user = b"\x00\x06\x00\x09abcd:efgh\x00\x00\x00"
  stun = b"\x00\x01" + struct.pack("!H", len(user)) + b"\x21\x12\xa4\x42" + bytes(12) + user
  rtp = b"\x80\x6f\x00\x01\x00\x00\x00\x01\x00\x00\x00\x02" + bytes(20)
  rtcp = b"\x80\xc8\x00\x06\x00\x00\x00\x02" + bytes(20)
  packets = b"".join(two(packet, b"") for packet in (stun, rtp, rtcp, b"\x16\xfe\xfd" + bytes(10)))
  return [two(SDP, packets)]


def descriptions() -> list[bytes]:
  says = SDP.decode()
  return [
    b"\x00\x00" + SDP,
    b"\x00\x01" + json.dumps({"type": "answer", "sdp": says}).encode(),
    b"\x00\x01" + json.dumps({"id": 1, "result": {"jsep": {"sdp": says}}}).encode(),
    b"\x00\x01" + json.dumps({"candidate": "candidate:1 1 udp 2130706431 127.0.0.1 9 typ host", "sdpMid": "0"}).encode(),
  ]


def turn() -> list[bytes]:
  head = b"\x21\x12\xa4\x42" + bytes(12)
  ask = b"\x00\x03" + b"\x00\x08" + head + b"\x00\x19\x00\x04\x11\x00\x00\x00"
  data = b"\x40\x00\x00\x05hello\x00\x00\x00"
  return [CUT + ask, CUT + ask + data, CUT + b"\x00\x01\x00\x00" + head]


def ai() -> list[bytes]:
  events = [
    ("message_start", {"type": "message_start", "message": {"id": "a", "model": "m", "usage": {"input_tokens": 5}}}),
    ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
    ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "hé"}}),
    ("content_block_start", {"type": "content_block_start", "index": 1,
                             "content_block": {"type": "tool_use", "id": "t", "name": "find", "input": {}}}),
    ("content_block_delta", {"type": "content_block_delta", "index": 1,
                             "delta": {"type": "input_json_delta", "partial_json": "{\"a\":"}}),
    ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 9}}),
    ("message_stop", {"type": "message_stop"}),
  ]
  stream = "".join(f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events)
  chat = {"model": "m", "max_tokens": 5, "stream": True, "stop": ["x"], "tools": [
    {"type": "function", "function": {"name": "find", "parameters": {"type": "object"}}}], "messages": [
    {"role": "system", "content": "be kind"},
    {"role": "user", "content": [{"type": "text", "text": "hi"}, {"type": "image_url", "image_url": {"url": "data:image/png;base64,AA=="}}]},
    {"role": "assistant", "tool_calls": [{"id": "t", "type": "function", "function": {"name": "find", "arguments": "{}"}}]},
    {"role": "tool", "tool_call_id": "t", "content": "found"}]}
  answer = {"id": "a", "model": "m", "content": [{"type": "text", "text": "hi"}, {"type": "tool_use", "id": "t", "name": "find", "input": {}}],
            "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 2}}
  error = {"type": "error", "error": {"type": "overloaded_error", "message": "busy"}}
  return [CUT + stream.encode(), *(CUT + json.dumps(one).encode() for one in (chat, answer, error))]


def mcp() -> list[bytes]:
  tools = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "read_file"}, {"name": "read_secret"}, {"name": "write"}]}}
  call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}
  said = json.dumps(tools).encode()
  return [CUT + said, b"\x05\x01event: message\ndata: " + said + b"\n\n", CUT + json.dumps(call).encode()]


def picker() -> list[bytes]:
  def field(number: int, inside: bytes) -> bytes:
    return bytes([number << 3 | 2, len(inside)]) + inside

  pick = field(1, b"x-gateway-destination-endpoint") + field(3, b"10.0.0.1:8000")
  message = field(1, field(1, field(2, field(1, field(1, pick)))))
  return [two(b"\x00" + struct.pack("!I", len(message)) + message, b"")]


def imports() -> list[bytes]:
  text = (ENGINE / "comparison/nginx.conf").read_bytes()
  more = b"""http { map $uri $a { default 0; ~^/x 1; } upstream b { ip_hash; server 10.0.0.1 weight=2; }
server { listen 443 ssl http2; server_name *.a.b ~^c$; if ($a) { return 301 https://$host$uri; }
location ~* \\.(png|jpg)$ { root /srv; expires 1h; try_files $uri @b; } location @b { proxy_pass http://b/; }
rewrite ^/(.*)$ /y/$1 last; include /etc/nginx/a.conf; } } stream { server { listen 53 udp; proxy_pass 10.0.0.1:53; } }"""
  return [text, more]


def http1() -> list[bytes]:
  return [b"\x00\x20" + said for said in (
    b"GET /a%20b?c=d HTTP/1.1\r\nHost: shop.example\r\nConnection: keep-alive\r\nCookie: a=b\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: [::1]:80\r\nContent-Length: 3\r\nExpect: 100-continue\r\nX-Forwarded-For: a\r\n\r\nabc",
    b"HTTP/1.1 200 OK\r\nDate: a\r\nTransfer-Encoding: chunked\r\nConnection: close, x\r\n\r\n",
    b"HTTP/1.0 304 x\r\nContent-Length: 5\r\nContent-Length: 5\r\nTrailer: a\r\n\r\n",
    b"3;a=\"b\"\r\nabc\r\n0A\r\n0123456789\r\n0\r\nx: y\r\n\r\n",
  )]


def http2() -> list[bytes]:
  def frame(kind: int, flags: int, stream: int, body: bytes = b"") -> bytes:
    return struct.pack("!I", len(body))[1:] + bytes([kind, flags]) + struct.pack("!I", stream) + body

  start = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, struct.pack("!HIHI", 4, 70000, 1, 100)) + frame(4, 1, 0)
  get = b"\x82\x84\x87\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff"
  post = b"\x83\x84\x87\x01\x01a\x40\x01x\x01y"
  end = frame(6, 0, 0, bytes(8)) + frame(7, 0, 0, bytes(8))
  return [b"\x40\x10" + start + said + end for said in (
    frame(1, 5, 1, get) + frame(1, 5, 3, b"\x82\x84\x87\xbe") + frame(8, 0, 0, struct.pack("!I", 9)),
    frame(1, 4, 1, post) + frame(0, 0, 1, b"abc") + frame(0, 9, 1, b"\x02de\0\0") + frame(2, 0, 1, bytes(5)),
    frame(1, 0x20, 1, bytes(5) + post) + frame(9, 4, 1, b"\x3f\x01") + frame(0, 0, 1, b"a" * 40) + frame(1, 5, 1, b"\x40\x01x\x01y"),
    frame(1, 4, 1, post) + frame(3, 0, 1, b"\0\0\0\x08") + frame(0, 1, 1, b"late"),
  )]


def http3() -> list[bytes]:
  head = b"\x00\x00\xd1\xc1\xd7\x50\x01a"
  post = b"\x00\x00\xd4\xc1\xd7\x50\x01a\x54\x013\x21x\x01y"
  return [
    b"\x05\x00\x01" + bytes([len(head)]) + head,
    b"\x01\x00\x01" + bytes([len(post)]) + post + b"\x00\x01a\x21\x02zz\x00\x02bc\x01\x06\0\0\x21x\x01y",
    b"\x03\x01\x00\x04\x07\x06\x80\x01\x00\x00\x08\x01\x07\x01\x00\x21\x00",
    b"\x03\x01\x02\x3f\xe1\x1f",
  ]


SEEDS = {
  "http1": http1, "http2": http2, "http3": http3,
  "ai": ai, "calls": calls, "conditions": conditions, "config": configs, "descriptions": descriptions, "dns": dns,
  "dns-answers": dns_answers, "filter": requests, "import": imports, "mcp": mcp, "mqtt": mqtt, "names": names,
  "picker": picker, "requests": requests, "socks": socks, "turn": turn,
  "rewrites": lambda: [b"/a%2fb?c=1&d", b"# HTTP/1.1\r\nHost: a\r\n\r\nGET /admin", "\u00e9 %zz%4".encode()],
  "capsules": lambda: [CUT + b"\x00\x06\x00hello", CUT + b"\x40\x40\x02ab\x00\x03\x00hi"],
}


def words_of_config() -> list[str]:
  schema = subprocess.run([ENGINE / "target/debug/limentin", "schema"], check=True, capture_output=True, text=True).stdout
  return sorted(set(re.findall(r'"([a-z][a-z0-9_-]{2,40})"', schema)))


def main(to: Path) -> None:
  nginx = re.findall(r'^\s+"([a-z_]{4,40})"', "".join(
    file.read_text() for file in (ENGINE / "crates/nginx-import/src").glob("**/*.rs")), re.M)
  values = re.findall(r"`([a-z_.]+)`", (ENGINE / "guide/values.md").read_text())
  words = {
    "config": words_of_config(),
    "import": sorted(set(nginx)),
    "conditions": sorted({*values, "starts_with", "ends_with", "contains", "not in", "${", "$$", "&&", "||"}),
  }
  for target, make in SEEDS.items():
    folder = to / "seeds" / target
    folder.mkdir(parents=True, exist_ok=True)
    for number, seed in enumerate(make()):
      (folder / str(number)).write_bytes(seed)
  (to / "words").mkdir(exist_ok=True)
  for target, known in words.items():
    (to / "words" / target).write_text("".join(f'"{word}"\n' for word in known))


if __name__ == "__main__":
  main(Path(sys.argv[1]))
