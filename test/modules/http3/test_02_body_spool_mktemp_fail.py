import hashlib
import os

MAX_SIZE = 20 * 1024 * 1024


def test_mktemp_failure_falls_back_to_memory_without_crashing(h3server_mktemp_fails):
    """Regression test for the heap overflow once fixed in on_recv_data():
    when apr_file_mktemp() fails (forced here via LD_PRELOAD), the stream
    permanently falls back to the in-memory buffer. Before the fix, the
    buffer's capacity was still clamped to H3RequestBodySpoolSize in that
    case, so growing it past that size wrote past the end of the
    allocation. A body well past the spool threshold must still be served
    correctly, with the worker surviving."""
    inst = h3server_mktemp_fails
    worker_pid_before = inst.worker_pid()

    body = os.urandom(5 * 1024 * 1024)
    expected = hashlib.sha256(body).hexdigest()
    code, _ = inst.put("/upload/fallback.bin", body)
    assert code == "201", f"unexpected status {code}"

    with open(inst.served_path("fallback.bin"), "rb") as f:
        assert hashlib.sha256(f.read()).hexdigest() == expected

    # The worker must still be the same process: a crash would have been
    # respawned under a new pid.
    assert inst.worker_pid() == worker_pid_before


def test_mktemp_failure_over_max_size_still_rejected_413(h3server_mktemp_fails):
    """Same fallback mode, but the body exceeds H3MaxRequestBodySize: the
    existing overflow check must still reject it with 413, not crash."""
    inst = h3server_mktemp_fails
    worker_pid_before = inst.worker_pid()

    body = os.urandom(MAX_SIZE + 1024 * 1024)
    code, _ = inst.put("/upload/fallback_over.bin", body)
    assert code == "413", f"unexpected status {code}"
    assert not os.path.exists(inst.served_path("fallback_over.bin"))
    assert inst.worker_pid() == worker_pid_before
