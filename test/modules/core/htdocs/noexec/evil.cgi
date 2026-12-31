#!/usr/bin/env python3
# Only reachable if something let this directory's "Options -ExecCGI"
# be bypassed. If this ever executes, the response body says so.
import sys
sys.stdout.write("Content-Type: text/plain\r\n\r\n")
sys.stdout.write("EXECUTED-AS-CGI\n")
