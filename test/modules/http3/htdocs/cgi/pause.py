#!/usr/bin/env python3
"""Send a little, pause for path-info seconds, then send 2 MB at once."""
import os
import sys
import time

out = sys.stdout.buffer
out.write(b"Content-Type: application/octet-stream\r\n\r\nfirst\n")
out.flush()
time.sleep(int(os.environ.get("PATH_INFO", "/0")[1:]))
out.write(b"x" * 2000000)
