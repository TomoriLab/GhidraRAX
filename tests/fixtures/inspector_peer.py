#!/usr/bin/env python3
"""Stand-in for an incompatible, offline or read-only Inspector."""

import json
import os
import socket
import struct
import sys
import time


def send(packet):
    body = json.dumps(packet).encode()
    sys.stdout.buffer.write(struct.pack(">I", len(body)) + body)
    sys.stdout.buffer.flush()


def read():
    size = struct.unpack(">I", sys.stdin.buffer.read(4))[0]
    return json.loads(sys.stdin.buffer.read(size))


mode = os.environ["RAX_PEER_MODE"]
if mode == "no-hello":
    sys.exit(0)
hello = json.loads(os.environ["RAX_PEER_HELLO"])
if mode == "wrong":
    hello["build"]["build_id"] = "other"
send(hello)
if mode == "wrong":
    assert not sys.stdin.buffer.read(1)
    sys.exit(0)
assert read()["op"] == "hello"
assert read()["op"] == "snapshot"
if mode == "unauthorized":
    send({"op": "invalidate"})
    assert read() == {"op": "error", "reason": "ReadOnly"}
if mode == "lost-reader":
    socket.socket(fileno=0).shutdown(socket.SHUT_RD)
send({"op": "presented", "backend": mode, "selected": None, "confirmed": 2})
if mode == "lost-reader":
    send({"op": "status"})
time.sleep(5)
