#!/usr/bin/env python3
# Output a response whose Content-Length matches its body or not, depending on
# the last segment of the path info: exact, long, short, slowshort (the body
# is short, after a part of it was flushed), invalid, nobody (no body), zero
# (a body with a Content-Length of 0), ows or owstab (a Content-Length
# followed by a space or a tab), lead0 (a Content-Length of 0005), dupsame,
# dupdiff or dupdiff3 (identical or differing repeated Content-Length values),
# manyN (N identical Content-Length lines), manydiff (3 differing ones), etag
# (with an ETag), te (with a Transfer-Encoding), notmodinv or nocontinv (a 304
# or a 204 with an invalid Content-Length), badhdr (with a malformed header
# line), redirlocal or redirext (a local redirect or one to another URL, with
# an invalid Content-Length) or big (32 MB written as fast as possible, then
# the file named by the query string created in CL_DONE_DIR).

import os
import sys
import time

name = os.getenv("PATH_INFO", "").rsplit("/", 1)[-1]
tail = (b"HTTP/1.1 302 Found\r\n"
        b"Location: /elsewhere\r\n"
        b"Content-Length: 0\r\n"
        b"\r\n")
cl, body = {
    "exact": (b"5", b"Hello"),
    "long": (b"3", b"Hel" + tail),
    "short": (b"10", b"Hello"),
    "slowshort": (b"10", b"Hello"),
    "invalid": (b"5x", b"Hello"),
    "nobody": (b"5", b""),
    "zero": (b"0", b"Hello"),
    "ows": (b"5 ", b"Hello"),
    "owstab": (b"5\t", b"Hello"),
    "lead0": (b"0005", b"Hello"),
    "dupsame": (b"3", b"Hel" + tail),
    "dupdiff": (b"10", b"Hello"),
    "dupdiff3": (b"5", b"Hello"),
    "notmodinv": (b"5x", b""),
    "nocontinv": (b"5x", b""),
    "big": (str(32 * 1024 * 1024).encode(), b""),
    "etag": (b"5", b"Hello"),
    "te": (b"3", b"Hello"),
    "badhdr": (b"5", b"Hello"),
    "manydiff": (b"5", b"Hello"),
    "redirlocal": (b"5x", b"Hello"),
    "redirext": (b"5x", b"Hello"),
}.get(name, (None, b"unknown"))
many = 0
if name.startswith("many") and name[4:].isdigit():
    cl, body, many = b"5", b"Hello", int(name[4:])

out = sys.stdout.buffer
if name == "notmodinv":
    out.write(b"Status: 304 Not Modified\r\n")
if name == "nocontinv":
    out.write(b"Status: 204 No Content\r\n")
out.write(b"Content-Type: text/plain\r\n")
if name == "te":
    out.write(b"Transfer-Encoding: chunked\r\n")
if name == "etag":
    out.write(b'ETag: "abc"\r\n')
if name == "redirlocal":
    out.write(b"Location: /cl.py/default/exact\r\n")
if name == "redirext":
    out.write(b"Location: http://example.com/elsewhere\r\n")
if name == "badhdr":
    out.write(b"This is not a header line\r\n")
if cl is not None:
    out.write(b"Content-Length: " + cl + b"\r\n")
out.write(b"Content-Length: 5\r\n" * max(many - 1, 0))
if name == "manydiff":
    for n in range(6, 8):
        out.write(b"Content-Length: %d\r\n" % n)
if name == "dupsame":
    out.write(b"Content-Length: 3\r\n")
if name == "dupdiff":
    out.write(b"Content-Length: 5\r\n")
if name == "dupdiff3":
    out.write(b"Content-Length: 10\r\n")
    out.write(b"Content-Length: 5\r\n")
out.write(b"\r\n")
out.write(body)
out.flush()
if name == "big":
    chunk = bytes(range(256)) * 256
    for _ in range(32 * 1024 * 1024 // len(chunk)):
        out.write(chunk)
    out.flush()
    # The query string is the basename of the file to create in the directory
    # of CL_DONE_DIR, if the test configures it
    done = os.getenv("QUERY_STRING", "")
    done_dir = os.getenv("CL_DONE_DIR")
    if (done_dir and done not in ("", ".", "..")
            and "/" not in done and "\\" not in done):
        with open(os.path.join(done_dir, done), "w"):
            pass
if name == "slowshort":
    time.sleep(1)
