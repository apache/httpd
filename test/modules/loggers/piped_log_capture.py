#!/usr/bin/env python3
"""Piped-log receiver for the BZ 54339 (PR 54339) regression test: reads
its stdin slowly and appends it to the file given as argv[1].

A throttled consumer is what lets several concurrent writers back up
against the shared pipe's capacity and race for the kernel's pipe lock
-- the real-world trigger for this bug (a slow downstream log consumer,
e.g. a remote shipper or rotatelogs under load). A plain `cat` drains
too fast for the race to show up reliably.

Uses a raw os.read(), not sys.stdin.buffer.read(): the latter loops
internally until it fills the requested size or hits EOF, so it would
hold back a final short chunk instead of returning whatever is
currently available in the pipe.
"""
import os
import sys
import time

with open(sys.argv[1], "ab") as out:
    while True:
        chunk = os.read(0, 4096)
        if not chunk:
            break
        out.write(chunk)
        out.flush()
        time.sleep(0.001)
