-- BZ 69668: calls libc exit() directly from this worker thread, the
-- same way some other fatal condition could, instead of going through
-- the normal MPM shutdown sequence. See test_006_one_process_exit.py.
os.exit(0)
