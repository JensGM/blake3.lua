--[[
The speed of blake3.lua. Run it from the repository's root:

    lua5.1 tests/bench.lua           (PUC Lua 5.1, the game's Lua)
    luajit -joff tests/bench.lua     (LuaJIT with the JIT compiler off)

It measures each backend that it can use: "bit" (the global bit table; when there is none, it
tries require("bit"), for example Lua BitOp) and "lua". The time is os.clock (CPU time).

  compression   the time of Blake3.hash of 1 MiB, divided by its 17407 compressions (16384
                blocks of the chunks and 1023 parents). It includes the read of the bytes.
  N x L bytes   the time of Blake3.hash of N different records of L bytes each
--]]

local root = arg and arg[1] or "."
if type(bit) ~= "table" then
    local ok, lib = pcall(require, "bit")
    if ok and type(lib) == "table" then bit = lib end
end
local Blake3 = dofile(root .. "/blake3.lua")

local function records(n, len)
    -- text like a JSON record, different in each record
    local out = {}
    local base = '{"id":123456,"value":987654,"count":20,"time":1766000000,"note":"'
    for i = 1, n do
        local s = base .. i .. ":"
        while #s < len do s = s .. string.char(97 + (#s * 7 + i) % 26) end
        out[i] = s:sub(1, len)
    end
    return out
end

local function time(f)
    -- repeat until at least 0.5 s; the time of one run
    local runs, t0 = 0, os.clock()
    local t
    repeat
        f()
        runs = runs + 1
        t = os.clock() - t0
    until t >= 0.5
    return t / runs
end

local sets = {
    { 1000, 60 }, { 1000, 300 }, { 1000, 1600 }, { 8192, 300 },
}
for _, s in ipairs(sets) do s.data = records(s[1], s[2]) end
local mib = string.rep("0123456789abcdef", 65536)

local backends = {}
if type(bit) == "table" then backends[#backends + 1] = "bit" end
backends[#backends + 1] = "lua"

print(string.format("%s; jit %s", _VERSION .. (jit and (" " .. jit.version) or ""),
    jit and tostring(jit.status()) or "none"))
for _, name in ipairs(backends) do
    assert(Blake3._use(name, bit), "the self-test of " .. name .. " fails")
    local hash = Blake3.hash
    local tc = time(function() hash(mib) end)
    local line = { string.format("%-4s  compression %.2f us", name, tc / 17407 * 1e6) }
    for _, s in ipairs(sets) do
        local data = s.data
        local t = time(function()
            for i = 1, #data do hash(data[i]) end
        end)
        line[#line + 1] = string.format("%d x %d B %.4f s (%.1f us each)", s[1], s[2], t,
            t / s[1] * 1e6)
    end
    print(table.concat(line, "; "))
end
