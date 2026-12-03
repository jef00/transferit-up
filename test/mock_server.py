"""
Fake transfer.it / MEGA bt7 backend for testing transferit-up.ps1 offline.

Serves the JSON API on :8765 and the WebSocket upload endpoint on :8766, then,
once the stop file appears, decrypts every uploaded file with transferit-py's own
crypto and checks it byte-for-byte against the source tree (and checks the MACs,
file keys, attributes and password hash).  Exit code 0 = all good.

usage: python mock_server.py <source_root> <stop_file> [password]
"""
import asyncio, os, secrets, struct, sys, zlib

from aiohttp import web
from Cryptodome.Cipher import AES
from Cryptodome.Util import Counter
from transferit._api import MegaAPI
from transferit._upload import iter_chunks
from transferit._crypto import (CHUNKMAP, ONE_MB, a32_to_bytes, b64url_decode, b64url_encode,
                                bytes_to_a32, condense_macs, decrypt_attr, encrypt_chunk_and_mac)

ROOT, STOP = sys.argv[1], sys.argv[2]
PASSWORD = sys.argv[3] if len(sys.argv) > 3 else None
API_PORT, WS_PORT = 8765, 8766
log, uploads, ends, tokens, handles = [], {}, {}, {}, {}
crc = lambda b, i=0: zlib.crc32(b, i) & 0xFFFFFFFF
b64a32 = lambda s: bytes_to_a32(b64url_decode(s))


async def api(req):
    cmd = (await req.json())[0]
    log.append(cmd)
    a = cmd["a"]
    if a == "up":
        r = "USERHNDL"
    elif a == "us":
        r = {"tsid": b64url_encode(secrets.token_bytes(32))}
    elif a == "usc":
        r = [[f"127.0.0.1:{WS_PORT}", "ul/test", 0]]
    elif a == "xn":
        r = ["XHxhXHxhXHxh", "ROOTHNDL"]
        handles["ROOTHNDL"] = ""
    elif a == "xp":
        n = cmd["n"][0]
        if n["t"] == 1:
            h = "D" + secrets.token_hex(4)[:7]
            name = decrypt_attr(n["a"], b64a32(n["k"]))["n"]
            handles[h] = (handles[cmd["t"]] + "/" + name).lstrip("/")
            r = {"f": [{"h": h}]}
        else:
            r = {"f": [{"h": "F" + secrets.token_hex(4)[:7]}]}
    else:
        r = 0
    return web.json_response([r])


def complete(fileno):
    f, end = uploads[fileno], ends.get(fileno)
    if end is None:
        return False
    pos, n = 0, 0
    while pos < end:
        if pos not in f:
            return False
        pos += len(f[pos]); n += 1
    return True


async def ws(req):
    sock = web.WebSocketResponse(max_msg_size=0)
    await sock.prepare(req)
    pending = None
    async for msg in sock:
        b = msg.data
        if pending is None:
            fileno, pos, length, c = struct.unpack("<IQII", b)
            if length:
                pending = (fileno, pos, length, c, b[:16]); continue
            assert c == crc(b[:16]), "bad header CRC"
            data = b""
        else:
            fileno, pos, length, c, h = pending; pending = None; data = b
            assert len(data) == length and c == crc(data, crc(h)), "bad chunk CRC"
        f = uploads.setdefault(fileno, {})
        if length:
            f[pos] = data
            body = bytes(4) + struct.pack("<Q", pos) + bytes([1, 0, 0])
            await sock.send_bytes(body + struct.pack("<I", crc(body)))
        if length == 0 or length < CHUNKMAP.get(pos, ONE_MB):
            ends[fileno] = pos + length
        if complete(fileno) and fileno not in tokens.values():
            tok = secrets.token_bytes(36)
            tokens[b64url_encode(tok)] = fileno
            body = bytes(4) + struct.pack("<Q", 0) + bytes([4, len(tok)]) + tok
            await sock.send_bytes(body + struct.pack("<I", crc(body)))
    return sock


def verify():
    ok = True
    def check(cond, what):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + what, flush=True)
        ok &= bool(cond)

    seen = set()
    for cmd in log:
        if cmd["a"] == "xn":
            print("transfer title:", decrypt_attr(cmd["at"], b64a32(cmd["k"])))
        if cmd["a"] == "xp" and cmd["n"][0]["t"] == 0:
            n = cmd["n"][0]
            fk = b64a32(n["k"])
            name = decrypt_attr(n["a"], fk)["n"]
            rel = (handles[cmd["t"]] + "/" + name).lstrip("/")
            ul = [fk[0] ^ fk[4], fk[1] ^ fk[5], fk[2] ^ fk[6], fk[3] ^ fk[7], fk[4], fk[5]]
            chunks = uploads[tokens[n["h"]]]
            plain, macs = b"", []
            for pos in sorted(chunks):
                ctr = Counter.new(64, prefix=a32_to_bytes(ul[4:6]), initial_value=pos // 16)
                p = AES.new(a32_to_bytes(ul[:4]), AES.MODE_CTR, counter=ctr).decrypt(chunks[pos])
                plain += p
                macs.append(encrypt_chunk_and_mac(p, ul, pos)[1])
            if iter_chunks(len(plain))[1]:
                macs.append(encrypt_chunk_and_mac(b"", ul, len(plain))[1])  # empty tail frame
            mac = condense_macs(macs, ul)
            src_path = os.path.join(ROOT, *rel.split("/"))
            src = open(src_path, "rb").read() if os.path.isfile(src_path) else None
            check(src == plain, f"{rel}: {len(plain)} bytes decrypt to the source file")
            check([mac[0] ^ mac[1], mac[2] ^ mac[3]] == fk[6:8], f"{rel}: MAC / file key")
            seen.add(rel)
        if cmd["a"] == "xm" and PASSWORD:
            check(cmd.get("pw") == MegaAPI.derive_password(cmd["xh"], PASSWORD), "password hash")
    expected = {os.path.relpath(os.path.join(d, f), ROOT).replace(os.sep, "/")
                for d, _, fs in os.walk(ROOT) for f in fs}
    check(seen == expected, f"all {len(expected)} files uploaded into the right folders")
    check(any(c["a"] == "xc" for c in log), "transfer closed")
    return ok


async def main():
    api_app = web.Application(client_max_size=1 << 30); api_app.router.add_post("/cs", api)
    ws_app = web.Application(); ws_app.router.add_get("/ul/test", ws)
    for app, port in ((api_app, API_PORT), (ws_app, WS_PORT)):
        runner = web.AppRunner(app); await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", port).start()
    print("mock ready", flush=True)
    while not os.path.exists(STOP):
        await asyncio.sleep(0.2)
    sys.exit(0 if verify() else 1)

asyncio.run(main())
