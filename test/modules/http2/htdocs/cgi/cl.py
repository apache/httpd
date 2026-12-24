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
# the file named by the query string created in CL_DONE_DIR), or with a
# chunked Transfer-Encoding and body: chunked, chunked-trailer,
# chunked-excess, chunked-short or chunked-bad, or chunked-gzip (with
# "Transfer-Encoding: gzip, chunked"), chunked-twice (two "chunked" lines),
# chunked-comma ("chunked, chunked"), chunked-lines (a "gzip" line and a
# "chunked" one), chunked-trail ("chunked,"), chunked-ows or chunked-case ("
# Chunked \t" or "CHUNKED", decoded), or notmodte or nocontte (a 304 or a 204
# with "Transfer-Encoding: gzip, chunked"), or chunked-split (a chunked body
# whose first line is written in two parts), or chunked-trailer-ows (a valid
# trailer field with spaces and tabs), chunked-trailer-lf,
# chunked-trailer-cr or chunked-trailer-ctl (an invalid trailer line: ended
# by a bare LF, with a CR or a control character inside), or chunked-longext
# (a chunk extension over the 8190 bytes limit of a line, with a control
# character after the limit), or chunked-trailers-100, chunked-trailers-101
# (100 trailer fields, valid, and 101, over the limit) or chunked-trailer-long
# (a trailer line over the 8190 bytes limit).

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
    "notmodte": (None, b""),
    "nocontte": (None, b""),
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

chunked = {
    "chunked": b"5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n",
    "chunked-trailer": b"5\r\nHello\r\n0\r\nX-Trailer: 1\r\n\r\n",
    "chunked-excess": b"5\r\nHello\r\n0\r\n\r\nEXTRA",
    "chunked-short": b"5\r\nHello\r\n6\r\n Wor",
    "chunked-bad": b"5\r\nHelloXX\r\n0\r\n\r\n",
    "chunked-split": b"5\r\nHello\r\n0\r\n\r\n",
    "chunked-trailer-ows": b"5\r\nHello\r\n0\r\nX-Trailer: \t1 \t2\t \r\n\r\n",
    "chunked-trailer-lf": b"5\r\nHello\r\n0\r\nX-Trailer: 1\n\r\n",
    "chunked-trailer-cr": b"5\r\nHello\r\n0\r\nX-Trailer: 1\r2\r\n\r\n",
    "chunked-trailer-ctl": b"5\r\nHello\r\n0\r\nX-Trailer: 1\x012\r\n\r\n",
    "chunked-longext": (b"5;" + b"x" * 9000 + b"\x01\r\nHello\r\n"
                        b"0\r\n\r\n"),
    "chunked-trailers-100": (b"5\r\nHello\r\n0\r\n"
                             + b"X-T: 1\r\n" * 100 + b"\r\n"),
    "chunked-trailers-101": (b"5\r\nHello\r\n0\r\n"
                             + b"X-T: 1\r\n" * 101 + b"\r\n"),
    "chunked-trailer-long": (b"5\r\nHello\r\n0\r\nX-T: " + b"x" * 9000
                             + b"\r\n\r\n"),
}
# the Transfer-Encoding lines of the chunked-* cases that are not "chunked"
te_lines = {
    "chunked-gzip": [b"gzip, chunked"],
    "chunked-twice": [b"chunked", b"chunked"],
    "chunked-comma": [b"chunked, chunked"],
    "chunked-lines": [b"gzip", b"chunked"],
    "chunked-trail": [b"chunked,"],
    "chunked-ows": [b"  Chunked \t"],
    "chunked-case": [b"CHUNKED"],
}
if name in te_lines:
    cl, body = None, chunked["chunked"]
elif name in chunked:
    cl, body = None, chunked[name]

out = sys.stdout.buffer
if name in ("notmodinv", "notmodte"):
    out.write(b"Status: 304 Not Modified\r\n")
if name in ("nocontinv", "nocontte"):
    out.write(b"Status: 204 No Content\r\n")
out.write(b"Content-Type: text/plain\r\n")
if name in te_lines:
    for value in te_lines[name]:
        out.write(b"Transfer-Encoding: " + value + b"\r\n")
elif name in ("notmodte", "nocontte"):
    out.write(b"Transfer-Encoding: gzip, chunked\r\n")
elif name == "te" or name in chunked:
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
if name == "chunked-split":
    # the first line in two reads
    out.write(body[:1])
    out.flush()
    time.sleep(0.2)
    body = body[1:]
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
