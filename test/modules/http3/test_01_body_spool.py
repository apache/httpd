import hashlib
import os
import signal
import subprocess
import time

import pytest

# Real end-to-end coverage for H3RequestBodySpoolSize (PR 70412): request
# bodies above the threshold are spooled to a temp file instead of an
# ever-growing in-memory buffer, while H3MaxRequestBodySize keeps capping the
# total. Uses a real httpd + curl --http3-only; no mocking of mod_http3
# internals. See conftest.py for why this suite manages its own httpd
# instance instead of using pyhttpd's.

SPOOL_SIZE = 65536
MAX_SIZE = 20 * 1024 * 1024


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _upload_and_check(h3server, name, size):
    data = os.urandom(size)
    code, _ = h3server.put(f"/upload/{name}", data)
    assert code == "201", f"PUT of {size} bytes got HTTP {code}"
    served = h3server.served_path(name)
    assert os.path.exists(served)
    assert hashlib.sha256(data).hexdigest() == _sha256(served)


def test_below_spool_threshold_served_correctly(h3server):
    _upload_and_check(h3server, "below.bin", SPOOL_SIZE - 1024)


def test_exact_spool_threshold_served_correctly(h3server):
    _upload_and_check(h3server, "exact.bin", SPOOL_SIZE)


def test_above_threshold_is_spooled_and_served_correctly(h3server):
    _upload_and_check(h3server, "spooled.bin", SPOOL_SIZE + 5 * 1024 * 1024)


def test_body_exceeding_max_size_rejected_413(h3server):
    data = os.urandom(MAX_SIZE + 1024 * 1024)
    code, _ = h3server.put("/upload/toolarge.bin", data)
    assert code == "413"
    assert not os.path.exists(h3server.served_path("toolarge.bin"))


def test_no_leftover_spool_file_after_success(h3server, tmp_path_factory):
    tmp_root = tmp_path_factory.getbasetemp().parent
    before = {p for p in os.listdir("/tmp") if p.startswith("h3body.")}
    _upload_and_check(h3server, "cleanup.bin", SPOOL_SIZE + 2 * 1024 * 1024)
    after = {p for p in os.listdir("/tmp") if p.startswith("h3body.")}
    assert after == before, f"spool file(s) leaked: {after - before}"


def test_concurrent_uploads_bounded_memory(h3server):
    """The memory regression this fix addresses: N concurrent uploads above
    the spool threshold must not cost N * body_size of worker RSS."""
    n = 6
    body_size = 8 * 1024 * 1024
    pid = h3server.worker_pid()
    baseline = h3server.rss_kb(pid)
    assert baseline is not None

    files = []
    for i in range(n):
        p = os.path.join(h3server.root, f"load_{i}.bin")
        with open(p, "wb") as f:
            f.write(os.urandom(body_size))
        files.append(p)

    procs = []
    for i, p in enumerate(files):
        args = ["curl", "-sk", "--http3-only", "--limit-rate", "2M",
                "-X", "PUT", f"{h3server.base_url}/upload/conc_{i}.bin",
                "-T", p, "-o", os.devnull, "-w", "%{http_code}"]
        procs.append(subprocess.Popen(args))

    peak = baseline
    while any(p.poll() is None for p in procs):
        cur = h3server.rss_kb(pid)
        if cur is not None and cur > peak:
            peak = cur
        time.sleep(0.1)
    for p in procs:
        assert p.wait(timeout=30) == 0

    delta_kb = peak - baseline
    # Pre-fix this was proportional to n * body_size (~96MB here); with the
    # fix in place it stays close to n * H3RequestBodySpoolSize. Half of one
    # body's worth of headroom is generous slack for connection/TLS overhead
    # while still failing hard if spooling regresses to full buffering.
    budget_kb = (n * SPOOL_SIZE + body_size // 2) // 1024
    assert delta_kb < budget_kb, (
        f"worker RSS grew {delta_kb}KB for {n} concurrent {body_size}-byte "
        f"uploads (budget {budget_kb}KB); request bodies may not be spooling")

    for i in range(n):
        served = h3server.served_path(f"conc_{i}.bin")
        assert os.path.exists(served)
        assert _sha256(files[i]) == _sha256(served)


def test_client_abort_mid_upload_leaves_no_spool_file(h3server):
    body_size = 40 * 1024 * 1024
    src = os.path.join(h3server.root, "abort_src.bin")
    with open(src, "wb") as f:
        f.write(os.urandom(body_size))

    before = {p for p in os.listdir("/tmp") if p.startswith("h3body.")}
    args = ["curl", "-sk", "--http3-only", "--limit-rate", "2M", "-X", "PUT",
            f"{h3server.base_url}/upload/abort.bin", "-T", src,
            "-o", os.devnull, "-w", "%{http_code}"]
    proc = subprocess.Popen(args)
    time.sleep(2)
    assert proc.poll() is None, "upload finished before it could be aborted"

    during = {p for p in os.listdir("/tmp") if p.startswith("h3body.")}
    assert during - before, "expected a spool file to exist mid-upload"

    proc.send_signal(signal.SIGKILL)
    proc.wait(timeout=10)

    # H3IdleTimeout is set to 5s in conftest.py's config, so the server
    # notices the dead connection and tears the stream down within that
    # bound; a SIGKILLed client sends no QUIC CONNECTION_CLOSE to detect
    # this any faster.
    deadline = time.time() + 15
    leftover = during - before
    while time.time() < deadline:
        leftover = {p for p in os.listdir("/tmp") if p.startswith("h3body.")} - before
        if not leftover:
            break
        time.sleep(0.5)
    assert not leftover, f"spool file(s) leaked after client abort: {leftover}"
    assert not os.path.exists(h3server.served_path("abort.bin"))
