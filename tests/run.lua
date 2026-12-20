--[[
The tests of blake3.lua. Run them from the repository's root with Lua 5.1 (the game's Lua) or
LuaJIT:

    lua5.1 tests/run.lua

The last line counts the checks that pass and fail; the exit status is 1 when one fails.

The vectors: tests/test_vectors.json is the file test_vectors/test_vectors.json of the BLAKE3
repository (see tests/test_vectors.NOTICE). Each case is an input length n (the input is the
bytes i % 251 for i = 0 .. n-1) and the 131-byte outputs of hash, keyed_hash and derive_key. The
key is "whats the Elvish word for friend"; the context is "BLAKE3 2019-12-27 16:29:52 test
vectors context". The reader below is a small pattern reader for this one file, not a JSON
parser.

Each check runs with each backend:
  bit           the global bit table of the interpreter, when there is one (LuaJIT: signed
                results)
  bit-unsigned  a bit table in pure Lua with results in 0 .. 2^32-1 (an emulation of a WoW-like
                bit library whose results are unsigned)
  bit-signed    a bit table in pure Lua with results in -2^31 .. 2^31-1 (as LuaJIT's)
  lua           the fallback with no bit library
--]]

local root = arg and arg[1] or "."
local Blake3 = dofile(root .. "/blake3.lua")
local loadBackend = Blake3.BACKEND

local passed, failed = 0, 0
local function check(name, ok, detail)
    if ok then
        passed = passed + 1
    else
        failed = failed + 1
        print("FAIL  " .. name .. (detail and ("  (" .. tostring(detail) .. ")") or ""))
    end
end

local function readFile(path)
    local f = assert(io.open(path, "rb"))
    local text = f:read("*a")
    f:close()
    return text
end

-- ---------------------------------------------------------------- the emulated bit tables
local P = 4294967296
local function byteTable(op)
    local t = {}
    for a = 0, 255 do
        for b = 0, 255 do
            local r, p, x, y = 0, 1, a, b
            for _ = 1, 8 do
                local xb, yb = x % 2, y % 2
                if op(xb, yb) then r = r + p end
                x, y, p = (x - xb) / 2, (y - yb) / 2, p * 2
            end
            t[a * 256 + b + 1] = r
        end
    end
    return t
end
local XOR = byteTable(function(x, y) return x ~= y end)
local AND = byteTable(function(x, y) return x == 1 and y == 1 end)
local OR = byteTable(function(x, y) return x == 1 or y == 1 end)

local function u32(x) return math.floor(x) % P end
local function bytewise(t)
    return function(a, b)
        a, b = u32(a), u32(b)
        local r, p = 0, 1
        for _ = 1, 4 do
            local a0, b0 = a % 256, b % 256
            r = r + t[a0 * 256 + b0 + 1] * p
            a, b, p = (a - a0) / 256, (b - b0) / 256, p * 256
        end
        return r
    end
end

local function emulatedBit(signed)
    local out = signed and function(x) if x >= 2147483648 then return x - P end return x end
        or function(x) return x end
    local bxor, band, bor = bytewise(XOR), bytewise(AND), bytewise(OR)
    return {
        bxor = function(a, b) return out(bxor(a, b)) end,
        band = function(a, b) return out(band(a, b)) end,
        bor = function(a, b) return out(bor(a, b)) end,
        bnot = function(a) return out(P - 1 - u32(a)) end,
        lshift = function(a, n) return out(u32(a) * 2 ^ (n % 32) % P) end,
        rshift = function(a, n) return out(math.floor(u32(a) / 2 ^ (n % 32))) end,
        arshift = function(a, n)
            local x = u32(a)
            if x >= 2147483648 then x = x - P end
            return out(u32(math.floor(x / 2 ^ (n % 32))))
        end,
        mod = function(a, b) return math.fmod(a, b) end,
    }
end

-- Each emulation gives the documented results on a few words
do
    for _, signed in ipairs({ false, true }) do
        local b = emulatedBit(signed)
        local name = signed and "bit-signed" or "bit-unsigned"
        local x = b.bxor(0xF0F0F0F0, 0x0FF00FF0)
        check(name .. " bxor", u32(x) == 0xFF00FF00 and ((x < 0) == signed), x)
        check(name .. " lshift", u32(b.lshift(0x80000001, 1)) == 2)
        check(name .. " rshift", b.rshift(0x80000000, 31) == 1)
        check(name .. " bor", u32(b.bor(0x80000000, 1)) == 0x80000001)
    end
end

local backends = {}
if type(bit) == "table" then backends[#backends + 1] = { "bit", "bit", bit } end
backends[#backends + 1] = { "bit-unsigned", "bit", emulatedBit(false) }
backends[#backends + 1] = { "bit-signed", "bit", emulatedBit(true) }
backends[#backends + 1] = { "lua", "lua" }

-- ---------------------------------------------------------------- the vectors
local json = readFile(root .. "/tests/test_vectors.json")
local KEY = json:match('"key": "([^"]*)"')
local CONTEXT = json:match('"context_string": "([^"]*)"')
local cases = {}
for n, h, k, d in json:gmatch('"input_len": (%d+),%s*"hash": "(%x+)",%s*"keyed_hash": "(%x+)",'
    .. '%s*"derive_key": "(%x+)"') do
    cases[#cases + 1] = { n = tonumber(n), hash = h, keyed = k, derive = d }
end
local _, listed = json:gsub('"input_len"', "")
check("the vectors are read", #cases == listed and #cases > 30 and KEY and CONTEXT,
    #cases .. " of " .. listed)
check("the key", KEY == "whats the Elvish word for friend")
check("the context", CONTEXT == "BLAKE3 2019-12-27 16:29:52 test vectors context")

local function input(n)
    local t = {}
    for i = 0, n - 1 do t[i + 1] = string.char(i % 251) end
    return table.concat(t)
end

-- Give data to h in pieces of the sizes in splits (again and again)
local function feed(h, data, splits)
    local pos, k = 1, 1
    while pos <= #data do
        local len = splits[k]
        h:update(data:sub(pos, pos + len - 1))
        pos = pos + len
        k = k % #splits + 1
    end
    return h
end

local SPLITS = {
    { 1 }, { 63 }, { 64 }, { 65 }, { 1023 }, { 1024 }, { 1025 },
    { 1, 63, 64, 65, 1023, 1024, 1025 }, { 7, 0, 129, 2048, 3 },
}

local hex = Blake3.hex
local counts = {}

for _, be in ipairs(backends) do
    local label, name, tbl = be[1], be[2], be[3]
    local before = passed + failed
    check(label .. ": the self-test passes", Blake3._use(name, tbl))
    check(label .. ": the backend", Blake3.BACKEND == name)
    for _, c in ipairs(cases) do
        local data = input(c.n)
        local id = label .. " n=" .. c.n
        -- the one-call functions: the 131-byte outputs and the 32-byte prefix
        check(id .. " hash", hex(Blake3.hash(data, 131)) == c.hash)
        check(id .. " hash 32", hex(Blake3.hash(data)) == c.hash:sub(1, 64))
        check(id .. " keyed_hash", hex(Blake3.keyedHash(KEY, data, 131)) == c.keyed)
        check(id .. " keyed_hash 32", hex(Blake3.keyedHash(KEY, data)) == c.keyed:sub(1, 64))
        check(id .. " derive_key", hex(Blake3.deriveKey(CONTEXT, data, 131)) == c.derive)
        check(id .. " derive_key 32", hex(Blake3.deriveKey(CONTEXT, data)) == c.derive:sub(1, 64))
        -- the incremental hasher, with each pattern of pieces
        for s, splits in ipairs(SPLITS) do
            -- (byte by byte only up to 8193 bytes, for the time)
            if not (#splits == 1 and splits[1] == 1 and c.n > 8193) then
                local h = feed(Blake3.new(), data, splits)
                check(id .. " new split " .. s, hex(h:finalize(131)) == c.hash)
            end
        end
        local h = feed(Blake3.newKeyed(KEY), data, SPLITS[8])
        check(id .. " newKeyed", hex(h:finalize(131)) == c.keyed)
        check(id .. " newKeyed 32", hex(h:finalize()) == c.keyed:sub(1, 64))
        h = feed(Blake3.newDeriveKey(CONTEXT), data, SPLITS[9])
        check(id .. " newDeriveKey", hex(h:finalize(131)) == c.derive)
        -- finalize does not change the hasher: the hash of the first half, then of all
        local half = math.floor(c.n / 2)
        h = Blake3.new():update(data:sub(1, half))
        h:finalize(10)
        h:update(data:sub(half + 1))
        check(id .. " finalize, then update", hex(h:finalize(131)) == c.hash)
        -- each shorter output is a prefix
        local long = Blake3.hash(data, 131)
        for _, len in ipairs({ 0, 1, 31, 33, 63, 64, 65, 130 }) do
            check(id .. " prefix " .. len, Blake3.hash(data, len) == long:sub(1, len))
        end
    end
    counts[#counts + 1] = label .. " " .. (passed + failed - before)
end

-- ---------------------------------------------------------------- the choice at load
-- No global bit, a bit table whose lshift does not cut to 32 bits, a bxor that raises an error,
-- and a bxor that gives a wrong result: the file uses the lua backend. Emulated bit tables:
-- the bit backend.
do
    local saved = bit
    local function loadWith(b)
        bit = b
        local ok, mod = pcall(dofile, root .. "/blake3.lua")
        bit = saved
        return ok and mod.BACKEND or ("error: " .. tostring(mod))
    end
    local wrong = emulatedBit(false)
    local x = wrong.bxor
    wrong.bxor = function(a, b) return x(a, b) + 1 end
    check("load: no bit", loadWith(nil) == "lua")
    check("load: a bit table with no bxor", loadWith({}) == "lua")
    check("load: a bxor that raises an error", loadWith({ bxor = function() error("no") end }) ==
        "lua")
    check("load: a wrong bxor", loadWith(wrong) == "lua")
    check("load: an unsigned bit", loadWith(emulatedBit(false)) == "bit")
    check("load: a signed bit", loadWith(emulatedBit(true)) == "bit")
    Blake3._use("lua")
    check("_use of a wrong bxor gives false", Blake3._use("bit", wrong) == false)
    check("a failed _use keeps the backend before it", Blake3.BACKEND == "lua"
        and Blake3.hex(Blake3.hash("")) == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
    check("a bad outLen stops before the hash", not pcall(Blake3.hash, string.rep("x", 100000), -1)
        and not pcall(Blake3.keyedHash, string.rep("k", 32), "x", 1.5)
        and not pcall(Blake3.deriveKey, "c", "x", "8"))
end

-- ---------------------------------------------------------------- other checks
Blake3._use(loadBackend == "bit" and "bit" or "lua", bit)
do
    -- a long output (2^20 bytes). The value of its last 32 bytes is from the Python package
    -- blake3 (the Rust implementation), not from test_vectors.json.
    local out = Blake3.hash("", 2 ^ 20)
    check("2^20 bytes: the length", #out == 2 ^ 20, #out)
    check("2^20 bytes: the first 131", hex(out:sub(1, 131)) == cases[1].hash)
    check("2^20 bytes: the last 32", hex(out:sub(-32)) ==
        "7bb0fec5892cc176b57e5ad84c0c26adc914478160d3cde01791b769064fa776")
    check("the hex of bytes", hex("\0\1\127\128\255") == "00017f80ff")
    check("a key of 31 bytes is an error", not pcall(Blake3.keyedHash, KEY:sub(2), "x"))
    check("a key of 31 bytes is an error (newKeyed)", not pcall(Blake3.newKeyed, KEY:sub(2)))
    check("data that is not a string is an error", not pcall(Blake3.hash, 5))
    check("a length of -1 is an error", not pcall(Blake3.hash, "", -1))
    check("a length of 1.5 is an error", not pcall(Blake3.hash, "", 1.5))
    check("update returns the hasher", Blake3.new():update("a"):update("b"):finalize() ==
        Blake3.hash("ab"))
    check("the version", Blake3.VERSION == "1.0.0")
end

print("backend at load: " .. tostring(loadBackend) .. "; checks per backend: " ..
    table.concat(counts, ", "))
print(string.format("%d passed, %d failed", passed, failed))
os.exit(failed == 0 and 0 or 1)
