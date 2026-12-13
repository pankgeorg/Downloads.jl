using Downloads, Test

module Fetch
using Downloads
using Downloads: Curl, InterruptWait, release!, join_task, p_func, arg_read_size,
    content_length, arg_read, arg_write, DOWNLOAD_LOCK, DOWNLOADER, EASY_HOOK, get_ca_roots

struct FDWatcher
    fd::Base.RawFD
    read::Bool
    write::Bool
end
Base.close(::FDWatcher) = nothing
Base.wait(::FDWatcher) = yield()

const open_fds = Set{Base.RawFD}()
const ready = Ref(false)
const status = Ref(0)
const reply_status = Ref(413)
const sent = Ref(false)
const writes = Int[]

function browser_io(req, n=length(req), reply=nothing)
    stream = IOBuffer(req)
    cmd = read(stream, UInt32)
    if cmd == HTTP_OPEN
        push!(open_fds, Base.RawFD(12))
        status[] = 0
        sent[] = false
        empty!(writes)
        return 14
    end
    @assert Base.RawFD(read(stream, Int32)) in open_fds
    if cmd == HTTP_ABORT
        status[] = Base.UV_ECANCELED
        return 0
    end
    status[] == 0 || return status[]
    if cmd == HTTP_WRITE
        push!(writes, n - 8)
        return 0
    elseif cmd == HTTP_HEAD
        ready[] || return Base.UV_EAGAIN
        head = IOBuffer()
        write(head, UInt32(reply_status[]), UInt32(1))
        http_field(head, "http://localhost/")
        http_field(head, "Too Large")
        bytes = take!(head)
        reply === nothing || copyto!(reply, bytes)
        return length(bytes)
    end
    @assert cmd == HTTP_READ
    sent[] && return 2
    sent[] = true
    copyto!(reply, UInt8[1, 2, 3])
    return 5
end

path = joinpath(dirname(pathof(Downloads)), "WASI.jl")
Base.include_string(@__MODULE__, replace(read(path, String),
    "import FileWatching: FDWatcher" => "",
    r"function browser_io\(req::Vector.*?\nend"s => "",
    "ccall(:close, Cint, (Cint,), fd)" => "delete!(open_fds, fd)"), path)

request(; input=nothing, output=IOBuffer(), interrupt=nothing, progress=nothing, throw=true) =
    browser_request("http://localhost/", input, output, nothing, Pair{String,String}[],
                    Inf, progress, false, nothing, throw, nothing, interrupt)
end

struct BlockedInput <: IO
    at_eof::Bool
    entered::Base.Event
    release::Base.Event
end
function block(io::BlockedInput)
    notify(io.entered)
    wait(io.release)
end
Base.eof(io::BlockedInput) = io.at_eof && (block(io); true)
Base.readavailable(io::BlockedInput) = (block(io); UInt8[1])
Base.readbytes!(io::BlockedInput, buf::Vector{UInt8}, n::Int) = (block(io); buf[1] = 1; 1)
Base.close(::BlockedInput) = error("cannot close input")

mutable struct EmptyInput <: IO
    reads::Int
end
Base.eof(::EmptyInput) = false
function Base.readavailable(io::EmptyInput)
    io.reads += 1
    Fetch.ready[] = true
    io.reads > 10 && error("retried without yielding")
    return UInt8[]
end
Base.readbytes!(io::EmptyInput, buf::Vector{UInt8}, n::Int) = length(readavailable(io))

@testset "Fetch with simulated host" begin
    for cancel in (true, false)
        @testset "blocked input, cancel = $cancel" begin
            input = BlockedInput(cancel, Base.Event(), Base.Event())
            interrupt = Base.Event()
            Fetch.ready[] = false
            task = @async try
                Fetch.request(; input, interrupt, throw=false)
            catch e
                e
            end
            wait(input.entered)
            cancel ? notify(interrupt) : (Fetch.ready[] = true)
            try
                @test timedwait(() -> istaskdone(task), 1) == :ok
                @test isempty(Fetch.open_fds)
            finally
                notify(input.release)
            end
            result = fetch(task)
            if cancel
                @test result isa TaskFailedException
            else
                @test result.status == 413
            end
            yield()
            @test isempty(Fetch.writes)
        end
    end
    @testset "empty read" begin
        Fetch.ready[] = false
        input = EmptyInput(0)
        @test Fetch.request(; input).status == 413
        @test input.reads == 1
    end
    @testset "bounded reads and serialized progress" begin
        Fetch.ready[] = false
        input = IOBuffer(zeros(UInt8, 3 * 65536))
        busy = Ref(false)
        overlap = Ref(false)
        function progress(total, now, size, uploaded)
            overlap[] |= busy[]
            busy[] = true
            Fetch.ready[] = true
            yield()
            busy[] = false
        end
        @test Fetch.request(; input, progress).status == 413
        @test !overlap[]
        @test position(input) == 65536
        @test Fetch.writes == [65536]
    end
    @testset "short write, throw = $throws" for throws in (true, false)
        Fetch.ready[] = true
        Fetch.reply_status[] = 200
        output = IOBuffer(maxsize=2)
        reported = Int64[]
        progress = (total, now, size, uploaded) -> push!(reported, now)
        result = try
            r = Fetch.request(; output, progress, throw=throws)
            @test !throws
            r
        catch e
            @test throws
            e
        end
        @test result isa RequestError && result.response.status == 200 &&
            result.code == Downloads.Curl.CURLE_WRITE_ERROR
        @test take!(output) == [1, 2]
        @test maximum(reported) == 2
        @test isempty(Fetch.open_fds)
    end
end
