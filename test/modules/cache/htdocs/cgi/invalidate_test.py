#!/usr/bin/env python3
import os
import sys

ETAG = '"fixed-etag-v1"'

length = int(os.environ.get("CONTENT_LENGTH", "0") or "0")
if length:
    sys.stdin.read(length)

if os.environ.get("HTTP_IF_NONE_MATCH") == ETAG:
    print("Status: 304 Not Modified")
    print(f"ETag: {ETAG}")
    print()
else:
    print("Content-Type: text/plain")
    print("Cache-Control: max-age=300")
    print(f"ETag: {ETAG}")
    print()
    print("cached body")
