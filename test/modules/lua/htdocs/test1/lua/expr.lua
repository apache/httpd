-- Both return values of r:expr() for the expression in ?<name>
local exprs = {
    match = "%{REQUEST_METHOD} == 'GET'",
    nomatch = "%{REQUEST_METHOD} == 'POST'",
    invalid = "%{REQUEST_METHOD} ==",
    -- parses, but fails when evaluated as the file is not there
    error = "%{file:/no/such/allowlist} == 'x'",
}

function handle(r)
    local expr = exprs[r.args]
    if not expr then return 404 end
    r.content_type = "text/plain"
    local value, err = r:expr(expr)
    r:puts(tostring(value), "|", type(err), "\n")
    return apache2.OK
end
