import FileWatching: FDWatcher

const HTTP_IO = UInt32(44)
const HTTP_V1 = 0x485401
const HTTP_OPEN, HTTP_HEAD, HTTP_READ, HTTP_WRITE, HTTP_ABORT = UInt32.(1:5)
const HTTP_CHUNK = 64 * 1024
const FETCH_OVERRIDES_WARNED = Threads.Atomic{Bool}(false)
const FETCH_OVERRIDES = (
    "JULIA_SSL_CA_ROOTS_PATH", "SSL_CERT_FILE", "SSL_CERT_DIR",
    "JULIA_SSL_NO_VERIFY_HOSTS", "JULIA_NO_VERIFY_HOSTS", "JULIA_ALWAYS_VERIFY_HOSTS",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
)

function browser_io(req::Vector{UInt8}, n::Int=length(req), reply::Union{Nothing,Vector{UInt8}}=nothing)
    out = reply === nothing ? C_NULL : reply
    cap = reply === nothing ? 0 : length(reply)
    return ccall((:uv__wasi_io_sync, "libuv"), Cint,
                 (UInt32, Ptr{UInt8}, Csize_t, Ptr{UInt8}, Csize_t, Ptr{UInt64}),
                 HTTP_IO, req, n, out, cap, C_NULL)
end

function browser_http(url)
    prefix = lowercase(first(url, 8))
    return (startswith(prefix, "http://") || startswith(prefix, "https://")) &&
        browser_io(UInt8[0, 0, 0, 0]) == HTTP_V1
end

function check_browser_options(downloader)
    if downloader === nothing
        downloader = @lock DOWNLOAD_LOCK DOWNLOADER[]
        EASY_HOOK[] === nothing || throw(ArgumentError("Browser fetch does not support curl easy hooks"))
    end
    if downloader !== nothing && downloader.easy_hook !== nothing
        throw(ArgumentError("Browser fetch does not support curl easy hooks"))
    end
    if !FETCH_OVERRIDES_WARNED[] &&
            (any(var -> haskey(ENV, var), FETCH_OVERRIDES) ||
             (downloader !== nothing && downloader.ca_roots != get_ca_roots()))
        if !Threads.atomic_xchg!(FETCH_OVERRIDES_WARNED, true)
            @warn "Browser fetch uses browser TLS trust and proxy settings; guest CA, verification, and proxy overrides are ignored"
        end
    end
end

function http_field(io, field)
    text = string(field)
    write(io, htol(UInt32(ncodeunits(text))))
    write(io, text)
end
http_field(io) = String(read(io, Int(ltoh(read(io, UInt32)))))

function http_open(url, method, headers, input, timeout)
    request = IOBuffer()
    write(request, htol(HTTP_OPEN), htol(UInt32(input)), htol(Float64(timeout)))
    http_field(request, method)
    http_field(request, url)
    for (name, value) in headers
        # Fetch handles compression and computes framing for its own request body.
        lowercase(name) in ("accept-encoding", "content-length") && continue
        http_field(request, name)
        http_field(request, value === nothing ? "" : value)
    end
    return Base.RawFD(http_check(browser_io(take!(request))) - 2)
end

function http_command(cmd, fd; extra=0)
    req = Vector{UInt8}(undef, 8 + extra)
    words = reinterpret(UInt32, view(req, 1:8))
    words[1] = htol(cmd)
    words[2] = htol(reinterpret(UInt32, fd))
    return req
end

struct BrowserTransferError <: Exception
    status::Cint
end

function http_check(status)
    status < 0 && throw(BrowserTransferError(status))
    return Int(status)
end

function http_poll(watch, req, n=length(req), reply=nothing)
    while true
        status = browser_io(req, n, reply)
        status == Base.UV_EAGAIN || return http_check(status)
        wait(watch)
    end
end

function http_upload(fd, input, progress, size, reading, cancelled)
    req = http_command(HTTP_WRITE, fd; extra=HTTP_CHUNK)
    buffer = view(req, 9:length(req))
    now = Int64(0)
    watching = FDWatcher(fd, false, true)
    try
        while true
            reading[] = true
            n = try
                readbytes!(input, buffer, length(buffer))
            catch
                cancelled[] && throw(BrowserTransferError(Base.UV_ECANCELED))
                rethrow()
            finally
                reading[] = false
            end
            try
                http_poll(watching, req, 8 + n)
            catch error
                error isa BrowserTransferError && error.status == Base.UV_EPIPE && return now
                rethrow()
            end
            n == 0 && return now
            now += n
            progress === nothing || progress(Int64(0), Int64(0), size, now)
        end
    finally
        close(watching)
    end
end

function http_response(watching, fd)
    req = http_command(HTTP_HEAD, fd)
    head = Vector{UInt8}(undef, http_poll(watching, req))
    http_check(browser_io(req, length(req), head))
    record = IOBuffer(head)
    status = Int(ltoh(read(record, UInt32)))
    raw_length = ltoh(read(record, UInt32)) != 0
    url, message = http_field(record), http_field(record)
    headers = Pair{String,String}[]
    while !eof(record)
        push!(headers, http_field(record) => http_field(record))
    end
    proto = startswith(url, "https:") ? "https" : "http"
    return Response(proto, url, status, message, headers), raw_length
end

function http_error(url, status, response)
    if status == Base.UV_ETIMEDOUT
        code, message = Curl.CURLE_OPERATION_TIMEDOUT, "Browser fetch timed out"
    elseif status == Base.UV_ECANCELED
        code, message = Curl.CURLE_ABORTED_BY_CALLBACK, "Browser fetch cancelled"
    elseif status == Base.UV_ECONNREFUSED
        code, message = Curl.CURLE_COULDNT_CONNECT, "Browser fetch failed (network, CORS or browser policy)"
    elseif status == Base.UV_EINVAL
        code, message = Curl.CURLE_URL_MALFORMAT, "Invalid browser fetch request"
    else
        code, message = Curl.CURLE_RECV_ERROR, "Browser fetch stream failed ($(Base.struverror(status)))"
    end
    return RequestError(url, Int(code), message, response)
end

function browser_request(url, input, output, method, headers, timeout, progress,
                         verbose, debug, throw_error, downloader, interrupt)
    check_browser_options(downloader)
    timeout > 0 || throw(ArgumentError("timeout must be positive, got $timeout"))
    method = something(method, input !== nothing ? "PUT" : output !== nothing ? "GET" : "HEAD")
    have_input = input !== nothing
    input = something(input, devnull)
    output = something(output, devnull)
    progress = p_func(progress, input, output, Int64)
    upload_size = Int64(something(arg_read_size(input), content_length(headers, Int64), 0))
    response = Ref{Union{Response,RequestError}}(Response("", String(url), 0, "", Pair{String,String}[]))
    debug_message = "Browser fetch: $method $url"
    if debug !== nothing
        debug("TEXT", debug_message)
    elseif verbose
        println(stderr, debug_message)
    end
    arg_read(input) do source
        arg_write(output) do sink
            finished, reading, cancelled = Ref(false), Ref(false), Ref(false)
            cancel = nothing
            try
                fd = http_open(url, method, headers, have_input, timeout)
                try
                    if interrupt !== nothing
                        cancel = @async begin
                            wait(interrupt)
                            if !finished[]
                                cancelled[] = true
                                browser_io(http_command(HTTP_ABORT, fd))
                                reading[] && close(source)
                            end
                        end
                    end
                    uploaded = have_input ?
                        http_upload(fd, source, progress, upload_size, reading, cancelled) : Int64(0)
                    watching = FDWatcher(fd, true, false)
                    try
                        result, raw_length = http_response(watching, fd)
                        response[] = result
                        total = raw_length ? something(content_length(result.headers, Int64), Int64(0)) : Int64(0)
                        now = Int64(0)
                        progress === nothing || progress(total, now, upload_size, uploaded)
                        req = http_command(HTTP_READ, fd)
                        buffer = Vector{UInt8}(undef, HTTP_CHUNK)
                        while true
                            n = http_poll(watching, req, length(req), buffer) - 2
                            n == 0 && break
                            GC.@preserve buffer Base.unsafe_write(sink, pointer(buffer), UInt(n))
                            now += n
                            progress === nothing || progress(total, now, upload_size, uploaded)
                        end
                    finally
                        close(watching)
                    end
                finally
                    finished[] = true
                    try
                        ccall(:close, Cint, (Cint,), fd)
                    finally
                        if cancel !== nothing
                            notify(interrupt)
                            wait(cancel)
                        end
                    end
                end
            catch error
                error isa BrowserTransferError || rethrow()
                failure = http_error(url, error.status, response[])
                throw_error && throw(failure)
                response[] = failure
            end
        end
    end
    return response[]
end
