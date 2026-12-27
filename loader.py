#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""loader for xishuapi daily checkin (decrypts daily_checkin.enc with XISHU_KEY from env)"""
import base64
import hashlib
import hmac
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    kh = os.environ.get("XISHU_KEY", "").strip()
    if len(kh) < 32:
        sys.exit("missing XISHU_KEY")
    try:
        key = bytes.fromhex(kh)
    except ValueError:
        sys.exit("bad XISHU_KEY")
    with open(os.path.join(HERE, "daily_checkin.enc"), "r", encoding="utf-8") as f:
        blob = json.load(f)
    nonce = base64.b64decode(blob["n"])
    ct = base64.b64decode(blob["d"])
    mac = hmac.new(key, b"xishu-checksum:" + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, base64.b64decode(blob["m"])):
        sys.exit("XISHU_KEY mismatch")
    out = bytearray()
    n = 0
    while n < len(ct):
        ks = hashlib.sha256(key + nonce + n.to_bytes(4, "big")).digest()
        chunk = ct[n:n + 32]
        out.extend(a ^ b for a, b in zip(chunk, ks))
        n += 32
    code = compile(bytes(out), "daily_checkin", "exec")
    g = {"__name__": "__main__", "__file__": "daily_checkin"}
    exec(code, g)


if __name__ == "__main__":
    main()
