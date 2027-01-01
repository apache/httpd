#!/usr/bin/env python3
# Brief pause under CGIScriptTimeout (1s) so a test can observe whether
# data preceding an SSI include was flushed to the client beforehand.
import time

time.sleep(0.7)
print("Content-Type: text/html")
print()
print("TAIL")
