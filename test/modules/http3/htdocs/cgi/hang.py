#!/usr/bin/env python3
"""Send a part of the response, then nothing for longer than Timeout."""
import sys
import time

out = sys.stdout.buffer
out.write(b"Content-Type: text/plain\r\n\r\n" + b"x" * 30000)
out.flush()
time.sleep(3)
