#!/usr/bin/env python3
import sys
import time
# Keep "\n" from becoming "\r\n" on Windows: the body would then be longer
# than the Content-Length, and so not cached.
sys.stdout.reconfigure(newline="\n")
body = f"time={time.time()}\n"
print("Content-Type: text/plain")
print("Cache-Control: must-revalidate, max-age=10")
print("Vary: Accept-Encoding")
print(f"Content-Length: {len(body)}")
print()
print(body, end="")
