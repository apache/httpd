-- a response written over about a second
function handle(r)
    r.content_type = "text/plain"
    for i = 1, 10 do
        r:puts("tick " .. i .. "\n")
        r:flush()
        r.usleep(100000)
    end
    r:puts("done\n")
    return apache2.OK
end
