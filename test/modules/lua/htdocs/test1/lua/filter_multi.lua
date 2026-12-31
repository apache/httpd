-- Three filters sharing one cached VM (LuaScope other than "once"):
-- each actually yields and runs to completion, so each gets its own
-- coroutine rooted on the shared parent at the same time. A fix that
-- assumes a filter's own coroutine is on top of the parent's stack
-- when released breaks as soon as more than one of these is live.
function in_filter(r)
    coroutine.yield()
    while bucket do
        coroutine.yield(string.upper(bucket))
    end
    coroutine.yield()
end

function out_filter_a(r)
    coroutine.yield()
    while bucket do
        coroutine.yield(bucket)
    end
    -- allocation churn right after EOS, enough to provoke a GC cycle
    -- under ordinary allocation pressure.
    local t = {}
    for i = 1, 20000 do t[i] = string.rep("y", 64) .. i end
    collectgarbage()
    coroutine.yield()
end

function out_filter_b(r)
    coroutine.yield()
    while bucket do
        coroutine.yield(bucket)
    end
    coroutine.yield()
end
