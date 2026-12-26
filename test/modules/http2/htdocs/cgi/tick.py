#!/usr/bin/env python3
import sys
import time

from requestparser import get_request_params

forms, files = get_request_params()
count = int(forms.get('count', 20))
wait = float(forms.get('wait', 0.2))

sys.stdout.write("Status: 200\r\n")
sys.stdout.write("Content-Type: text/event-stream\r\n")
sys.stdout.write("\r\n")
sys.stdout.flush()
for i in range(count):
    sys.stdout.write("data: tick %d\n\n" % i)
    sys.stdout.flush()
    time.sleep(wait)
