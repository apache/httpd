-- Like exit.lua, but after a short, fixed delay, so a SIGTERM or a
-- second request to this same script can deterministically race the
-- os.exit() call. See test_006_one_process_exit.py.
function handle(r)
    r.usleep(300000)
    os.exit(0)
end
