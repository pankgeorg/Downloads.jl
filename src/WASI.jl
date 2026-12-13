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

struct BrowserWriteError <: Exception end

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

function http_read(input, buffer, stopped)
    has_eof = applicable(eof, input)
    while !stopped[]
        has_eof && eof(input) && return 0
        stopped[] && break
        available = applicable(bytesavailable, input) ? bytesavailable(input) : HTTP_CHUNK
        stopped[] && break
        n = readbytes!(input, buffer, Int(clamp(available, 1, HTTP_CHUNK)))
        (n > 0 || !has_eof || stopped[]) && return n
        sleep(0.001)
    end
    return 0
end

function http_upload(fd, input, progress, size, reading, stopped, uploaded)
    req = http_command(HTTP_WRITE, fd; extra=HTTP_CHUNK)
    buffer = Vector{UInt8}(undef, HTTP_CHUNK)
    while !stopped[]
        # Cleanup may detach this task at any point in the input operation.
        reading[] = true
        n = try
            http_read(input, buffer, stopped)
        catch
            stopped[] && return
            rethrow()
        finally
            reading[] = false
        end
        stopped[] && return
        copyto!(req, 9, buffer, 1, n)
        watching = FDWatcher(fd, false, true)
        try
            http_poll(watching, req, 8 + n)
        catch error
            error isa BrowserTransferError && error.status == Base.UV_EPIPE && return
            rethrow()
        finally
            close(watching)
        end
        n == 0 && return
        uploaded[] += n
        progress === nothing || progress(Int64(0), Int64(0), size, uploaded[])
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
    timeout_ms = Curl.timeout_milliseconds(timeout)
    seconds = iszero(timeout_ms) ? Inf : timeout_ms / 1000
    verb = something(method, input !== nothing ? "PUT" : output !== nothing ? "GET" : "HEAD")
    have_input = input !== nothing
    input = something(input, devnull)
    output = something(output, devnull)
    callback = p_func(progress, input, output, Int64)
    progress_lock = ReentrantLock()
    report = callback === nothing ? nothing : (args...) -> @lock progress_lock callback(args...)
    upload_size = Int64(something(arg_read_size(input), content_length(headers, Int64), 0))
    response = Ref{Union{Response,RequestError}}(Response("", String(url), 0, "", Pair{String,String}[]))
    debug_message = "Browser fetch: $verb $url"
    if debug !== nothing
        debug("TEXT", debug_message)
    elseif verbose
        println(stderr, debug_message)
    end
    arg_read(input) do source
        arg_write(output) do sink
            try
                fd = http_open(url, verb, headers, have_input, seconds)
                http_transfer!(response, fd, source, sink, have_input, upload_size, report, interrupt)
            catch error
                failure = if error isa BrowserWriteError
                    RequestError(url, Int(Curl.CURLE_WRITE_ERROR), "Short write to output", response[])
                elseif error isa BrowserTransferError
                    http_error(url, error.status, response[])
                else
                    rethrow()
                end
                throw_error && throw(failure)
                response[] = failure
            end
        end
    end
    return response[]
end

function http_transfer!(response, fd, source, sink, have_input, upload_size, progress, interrupt)
    stopped, reading, finished = Ref(false), Ref(false), Ref(false)
    uploaded = Ref(Int64(0))
    waiter = interrupt === nothing ? nothing : InterruptWait(interrupt)
    cancel = uploader = nothing
    try
        if waiter !== nothing
            cancel = Curl.shielded() do
                @async begin
                    wait(waiter) && !finished[] || return
                    browser_io(http_command(HTTP_ABORT, fd))
                    # An abort has no effect after Fetch has finished or failed.
                    if browser_io(http_command(HTTP_HEAD, fd)) == Base.UV_ECANCELED
                        stopped[] = true
                        have_input && close(source)
                    end
                end
            end
        end
        if have_input
            uploader = @async try
                http_upload(fd, source, progress, upload_size, reading, stopped, uploaded)
            catch error
                stopped[] && error isa BrowserTransferError && return
                browser_io(http_command(HTTP_ABORT, fd))
                rethrow()
            end
        end
        watching = FDWatcher(fd, true, false)
        try
            result, raw_length = http_response(watching, fd)
            stopped[] = true
            response[] = result
            total = raw_length ? something(content_length(result.headers, Int64), Int64(0)) : Int64(0)
            now = Int64(0)
            progress === nothing || progress(total, now, upload_size, uploaded[])
            req = http_command(HTTP_READ, fd)
            buffer = Vector{UInt8}(undef, HTTP_CHUNK)
            while true
                n = http_poll(watching, req, length(req), buffer) - 2
                n == 0 && break
                written = GC.@preserve buffer Base.unsafe_write(sink, pointer(buffer), UInt(n))
                now += Int64(written)
                progress === nothing || progress(total, now, upload_size, uploaded[])
                written == n || throw(BrowserWriteError())
            end
        finally
            close(watching)
        end
    finally
        stopped[] = finished[] = true
        http_cleanup(fd, waiter, cancel, uploader, reading)
        Curl.check_cancelled()
        for task in (uploader, cancel)
            if task !== nothing && istaskfailed(task)
                task.exception isa BrowserTransferError && throw(task.exception)
                throw(TaskFailedException(task))
            end
        end
    end
end

function http_cleanup(fd, waiter, cancel, uploader, reading)
    Curl.shielded() do
        try
            browser_io(http_command(HTTP_ABORT, fd))
            waiter === nothing || release!(waiter)
            join_task(cancel)
            reading[] || join_task(uploader)
        finally
            ccall(:close, Cint, (Cint,), fd)
        end
    end
end
