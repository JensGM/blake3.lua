--[[
blake3.lua: the BLAKE3 hash function in plain Lua 5.1, for World of Warcraft addons. A port to
Lua of the BLAKE3 reference implementation (reference_impl/reference_impl.rs of
https://github.com/BLAKE3-team/BLAKE3). BLAKE3 is by Jack O'Connor, Jean-Philippe Aumasson,
Samuel Neves and Zooko Wilcox-O'Hearn. This port is not an official BLAKE3 release.
Upstream gives BLAKE3 under CC0 1.0 (and also Apache 2.0); this port is released into the public
domain under CC0 1.0 (see LICENSE). README.md has the credit, the use and the tests.

How to load it:
  - an addon lists blake3.lua in its .toc: the file puts the module in the addon's namespace,
    as ns.Blake3 (the second value of ...). It makes no global name.
  - outside the game: local Blake3 = dofile("blake3.lua") (the file returns the module).

  Blake3.hash(data, outLen)                  the hash of data: a string of outLen raw bytes
                                             (default 32)
  Blake3.keyedHash(key, data, outLen)        the keyed hash; key is a string of 32 bytes
  Blake3.deriveKey(context, material, outLen) the key derivation function; context is a
                                             fixed, unique text of the application
  Blake3.hex(bytes)                          the bytes as lower-case hexadecimal text
  Blake3.new()                               an incremental hasher (also newKeyed(key) and
  Blake3.newKeyed(key)                       newDeriveKey(context)):
  Blake3.newDeriveKey(context)                 h:update(data)    adds bytes; returns h
                                               h:finalize(outLen) the output (any length);
                                               it does not change h, so update can go on
  Blake3.VERSION                             the version of the library
  Blake3.BACKEND                             "bit" (the global bit library) or "lua" (no bit
                                             library)

The data, the key, the context and the outputs are Lua strings of bytes. outLen is a whole
number from 0 up; the output is an extendable output (XOF): the first 32 bytes of a longer
output are the default hash.

Numbers are doubles: Lua 5.1 has no 64-bit integers. Each 32-bit word is a number in 0..2^32-1.
The chunk counter is one number (exact up to 2^53) that is split into a low and a high word
with % 2^32 at each compression. Additions are reduced with % 2^32.

The backends. The WoW client has a global bit table (band, bor, bxor, lshift, rshift, ...).
Whether its results are signed or unsigned 32-bit numbers is not documented (LuaJIT's bit gives
signed results). The "bit" backend uses only bit.bxor, and it is correct for both: it reduces
each sum and each bxor result with % 2^32. A rotation is a division and a multiplication; in
PUC Lua 5.1 this was faster than bit.rshift, bit.lshift and bit.bor (tests/bench.lua). At load,
the file hashes two known inputs with the bit backend. If there is no bit table, or a result is
wrong, or a call raises an error, it uses the "lua" backend: xor by a table of 65536 byte pairs
(made only then, about 1 MB), and the same rotations.

Blake3._use(name, bitTable) selects a backend (for the tests): name "bit" (bitTable, or the
global bit) or "lua". It returns true when the self-test passes.
--]]

local _, ns = ...
local Blake3 = {}
Blake3.VERSION = "1.0.0"
if type(ns) == "table" then ns.Blake3 = Blake3 end

local byte, char, sub, rep, concat, format, floor =
    string.byte, string.char, string.sub, string.rep, table.concat, string.format, math.floor
local error, type, tostring, pcall, unpack, setmetatable =
    error, type, tostring, pcall, unpack, setmetatable

local P = 4294967296 -- 2^32

-- The flags of the domain separation (reference_impl.rs). They are distinct bits, so the code
-- adds them.
local CHUNK_START = 1
local CHUNK_END = 2
local PARENT = 4
local ROOT = 8
local KEYED_HASH = 16
local DERIVE_KEY_CONTEXT = 32
local DERIVE_KEY_MATERIAL = 64

local IV = {
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

--[[
The compression function. Both backends have this form:

  compress(cv, m, ctr, blockLen, flags, out, full)

cv: 8 words (the chaining value); m: 16 words (the message block); ctr: the counter (a number
below 2^53); out: the table for the result. It writes out[1..8] (the first 8 words of the
output: the new chaining value). When full is true, it also writes out[9..16] (for the root
output). out can be cv when full is false. The state is 16 local numbers; the function makes
no table. The 7 rounds are a loop: after each round the message words are permuted
(MSG_PERMUTATION of reference_impl.rs). Each group of 4 lines is one call of the function G
(g of reference_impl.rs): the columns first, then the diagonals.
--]]

local compress -- the compression function of the backend in use

local function makeBitCompress(bitlib)
    local bxor = bitlib.bxor
    if type(bxor) ~= "function" then return nil end
    local iv0, iv1, iv2, iv3 = IV[1], IV[2], IV[3], IV[4]
    return function(cv, m, ctr, blockLen, flags, out, full)
        local m0, m1, m2, m3, m4, m5, m6, m7 = m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8]
        local m8, m9, m10, m11, m12, m13, m14, m15 =
            m[9], m[10], m[11], m[12], m[13], m[14], m[15], m[16]
        local v0, v1, v2, v3, v4, v5, v6, v7 = cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], cv[8]
        local v8, v9, v10, v11 = iv0, iv1, iv2, iv3
        local v12 = ctr % P
        local v13, v14, v15 = (ctr - v12) / P, blockLen, flags
        local t, s
        for _ = 1, 7 do
            -- G(v0, v4, v8, v12, m0, m1)
            v0 = (v0 + v4 + m0) % P; t = bxor(v12, v0) % P; s = t % 65536; v12 = (t - s) / 65536 + s * 65536
            v8 = (v8 + v12) % P; t = bxor(v4, v8) % P; s = t % 4096; v4 = (t - s) / 4096 + s * 1048576
            v0 = (v0 + v4 + m1) % P; t = bxor(v12, v0) % P; s = t % 256; v12 = (t - s) / 256 + s * 16777216
            v8 = (v8 + v12) % P; t = bxor(v4, v8) % P; s = t % 128; v4 = (t - s) / 128 + s * 33554432
            -- G(v1, v5, v9, v13, m2, m3)
            v1 = (v1 + v5 + m2) % P; t = bxor(v13, v1) % P; s = t % 65536; v13 = (t - s) / 65536 + s * 65536
            v9 = (v9 + v13) % P; t = bxor(v5, v9) % P; s = t % 4096; v5 = (t - s) / 4096 + s * 1048576
            v1 = (v1 + v5 + m3) % P; t = bxor(v13, v1) % P; s = t % 256; v13 = (t - s) / 256 + s * 16777216
            v9 = (v9 + v13) % P; t = bxor(v5, v9) % P; s = t % 128; v5 = (t - s) / 128 + s * 33554432
            -- G(v2, v6, v10, v14, m4, m5)
            v2 = (v2 + v6 + m4) % P; t = bxor(v14, v2) % P; s = t % 65536; v14 = (t - s) / 65536 + s * 65536
            v10 = (v10 + v14) % P; t = bxor(v6, v10) % P; s = t % 4096; v6 = (t - s) / 4096 + s * 1048576
            v2 = (v2 + v6 + m5) % P; t = bxor(v14, v2) % P; s = t % 256; v14 = (t - s) / 256 + s * 16777216
            v10 = (v10 + v14) % P; t = bxor(v6, v10) % P; s = t % 128; v6 = (t - s) / 128 + s * 33554432
            -- G(v3, v7, v11, v15, m6, m7)
            v3 = (v3 + v7 + m6) % P; t = bxor(v15, v3) % P; s = t % 65536; v15 = (t - s) / 65536 + s * 65536
            v11 = (v11 + v15) % P; t = bxor(v7, v11) % P; s = t % 4096; v7 = (t - s) / 4096 + s * 1048576
            v3 = (v3 + v7 + m7) % P; t = bxor(v15, v3) % P; s = t % 256; v15 = (t - s) / 256 + s * 16777216
            v11 = (v11 + v15) % P; t = bxor(v7, v11) % P; s = t % 128; v7 = (t - s) / 128 + s * 33554432
            -- G(v0, v5, v10, v15, m8, m9)
            v0 = (v0 + v5 + m8) % P; t = bxor(v15, v0) % P; s = t % 65536; v15 = (t - s) / 65536 + s * 65536
            v10 = (v10 + v15) % P; t = bxor(v5, v10) % P; s = t % 4096; v5 = (t - s) / 4096 + s * 1048576
            v0 = (v0 + v5 + m9) % P; t = bxor(v15, v0) % P; s = t % 256; v15 = (t - s) / 256 + s * 16777216
            v10 = (v10 + v15) % P; t = bxor(v5, v10) % P; s = t % 128; v5 = (t - s) / 128 + s * 33554432
            -- G(v1, v6, v11, v12, m10, m11)
            v1 = (v1 + v6 + m10) % P; t = bxor(v12, v1) % P; s = t % 65536; v12 = (t - s) / 65536 + s * 65536
            v11 = (v11 + v12) % P; t = bxor(v6, v11) % P; s = t % 4096; v6 = (t - s) / 4096 + s * 1048576
            v1 = (v1 + v6 + m11) % P; t = bxor(v12, v1) % P; s = t % 256; v12 = (t - s) / 256 + s * 16777216
            v11 = (v11 + v12) % P; t = bxor(v6, v11) % P; s = t % 128; v6 = (t - s) / 128 + s * 33554432
            -- G(v2, v7, v8, v13, m12, m13)
            v2 = (v2 + v7 + m12) % P; t = bxor(v13, v2) % P; s = t % 65536; v13 = (t - s) / 65536 + s * 65536
            v8 = (v8 + v13) % P; t = bxor(v7, v8) % P; s = t % 4096; v7 = (t - s) / 4096 + s * 1048576
            v2 = (v2 + v7 + m13) % P; t = bxor(v13, v2) % P; s = t % 256; v13 = (t - s) / 256 + s * 16777216
            v8 = (v8 + v13) % P; t = bxor(v7, v8) % P; s = t % 128; v7 = (t - s) / 128 + s * 33554432
            -- G(v3, v4, v9, v14, m14, m15)
            v3 = (v3 + v4 + m14) % P; t = bxor(v14, v3) % P; s = t % 65536; v14 = (t - s) / 65536 + s * 65536
            v9 = (v9 + v14) % P; t = bxor(v4, v9) % P; s = t % 4096; v4 = (t - s) / 4096 + s * 1048576
            v3 = (v3 + v4 + m15) % P; t = bxor(v14, v3) % P; s = t % 256; v14 = (t - s) / 256 + s * 16777216
            v9 = (v9 + v14) % P; t = bxor(v4, v9) % P; s = t % 128; v4 = (t - s) / 128 + s * 33554432
            m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15 =
                m2, m6, m3, m10, m7, m0, m4, m13, m1, m11, m12, m5, m9, m14, m15, m8
        end
        if full then
            out[9] = bxor(v8, cv[1]) % P; out[10] = bxor(v9, cv[2]) % P
            out[11] = bxor(v10, cv[3]) % P; out[12] = bxor(v11, cv[4]) % P
            out[13] = bxor(v12, cv[5]) % P; out[14] = bxor(v13, cv[6]) % P
            out[15] = bxor(v14, cv[7]) % P; out[16] = bxor(v15, cv[8]) % P
        end
        out[1] = bxor(v0, v8) % P; out[2] = bxor(v1, v9) % P
        out[3] = bxor(v2, v10) % P; out[4] = bxor(v3, v11) % P
        out[5] = bxor(v4, v12) % P; out[6] = bxor(v5, v13) % P
        out[7] = bxor(v6, v14) % P; out[8] = bxor(v7, v15) % P
    end
end

-- The "lua" backend: no bit library. X[a * 256 + b + 1] is a xor b for two bytes. The xor of
-- two words splits each into 4 bytes; the rotations by 16 and 8 put the bytes back in their
-- new places, and the rotations by 12 and 7 are a division and a multiplication.
local X

local function makeXorTable()
    if X then return end
    X = {}
    for a = 0, 255 do
        for b = 0, 255 do
            local r, p, x, y = 0, 1, a, b
            for _ = 1, 8 do
                local xb, yb = x % 2, y % 2
                if xb ~= yb then r = r + p end
                x, y, p = (x - xb) / 2, (y - yb) / 2, p * 2
            end
            X[a * 256 + b + 1] = r
        end
    end
end

local function makeLuaCompress()
    makeXorTable()
    local X = X
    -- the 4 bytes of a xor b, low byte first (a and b in 0..2^32-1)
    local function xb(a, b)
        local a0, b0 = a % 256, b % 256
        a, b = (a - a0) / 256, (b - b0) / 256
        local a1, b1 = a % 256, b % 256
        a, b = (a - a1) / 256, (b - b1) / 256
        local a2, b2 = a % 256, b % 256
        a, b = (a - a2) / 256, (b - b2) / 256
        return X[a0 * 256 + b0 + 1], X[a1 * 256 + b1 + 1], X[a2 * 256 + b2 + 1], X[a * 256 + b + 1]
    end
    local function xr0(a, b)
        local x0, x1, x2, x3 = xb(a, b)
        return x0 + x1 * 256 + x2 * 65536 + x3 * 16777216
    end
    local function xr16(a, b)
        local x0, x1, x2, x3 = xb(a, b)
        return x2 + x3 * 256 + x0 * 65536 + x1 * 16777216
    end
    local function xr8(a, b)
        local x0, x1, x2, x3 = xb(a, b)
        return x1 + x2 * 256 + x3 * 65536 + x0 * 16777216
    end
    local function xr12(a, b)
        local x0, x1, x2, x3 = xb(a, b)
        local v = x0 + x1 * 256 + x2 * 65536 + x3 * 16777216
        local lo = v % 4096
        return (v - lo) / 4096 + lo * 1048576
    end
    local function xr7(a, b)
        local x0, x1, x2, x3 = xb(a, b)
        local v = x0 + x1 * 256 + x2 * 65536 + x3 * 16777216
        local lo = v % 128
        return (v - lo) / 128 + lo * 33554432
    end
    local iv0, iv1, iv2, iv3 = IV[1], IV[2], IV[3], IV[4]
    return function(cv, m, ctr, blockLen, flags, out, full)
        local m0, m1, m2, m3, m4, m5, m6, m7 = m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8]
        local m8, m9, m10, m11, m12, m13, m14, m15 =
            m[9], m[10], m[11], m[12], m[13], m[14], m[15], m[16]
        local v0, v1, v2, v3, v4, v5, v6, v7 = cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], cv[8]
        local v8, v9, v10, v11 = iv0, iv1, iv2, iv3
        local v12 = ctr % P
        local v13, v14, v15 = (ctr - v12) / P, blockLen, flags
        for _ = 1, 7 do
            -- G(v0, v4, v8, v12, m0, m1)
            v0 = (v0 + v4 + m0) % P; v12 = xr16(v12, v0)
            v8 = (v8 + v12) % P; v4 = xr12(v4, v8)
            v0 = (v0 + v4 + m1) % P; v12 = xr8(v12, v0)
            v8 = (v8 + v12) % P; v4 = xr7(v4, v8)
            -- G(v1, v5, v9, v13, m2, m3)
            v1 = (v1 + v5 + m2) % P; v13 = xr16(v13, v1)
            v9 = (v9 + v13) % P; v5 = xr12(v5, v9)
            v1 = (v1 + v5 + m3) % P; v13 = xr8(v13, v1)
            v9 = (v9 + v13) % P; v5 = xr7(v5, v9)
            -- G(v2, v6, v10, v14, m4, m5)
            v2 = (v2 + v6 + m4) % P; v14 = xr16(v14, v2)
            v10 = (v10 + v14) % P; v6 = xr12(v6, v10)
            v2 = (v2 + v6 + m5) % P; v14 = xr8(v14, v2)
            v10 = (v10 + v14) % P; v6 = xr7(v6, v10)
            -- G(v3, v7, v11, v15, m6, m7)
            v3 = (v3 + v7 + m6) % P; v15 = xr16(v15, v3)
            v11 = (v11 + v15) % P; v7 = xr12(v7, v11)
            v3 = (v3 + v7 + m7) % P; v15 = xr8(v15, v3)
            v11 = (v11 + v15) % P; v7 = xr7(v7, v11)
            -- G(v0, v5, v10, v15, m8, m9)
            v0 = (v0 + v5 + m8) % P; v15 = xr16(v15, v0)
            v10 = (v10 + v15) % P; v5 = xr12(v5, v10)
            v0 = (v0 + v5 + m9) % P; v15 = xr8(v15, v0)
            v10 = (v10 + v15) % P; v5 = xr7(v5, v10)
            -- G(v1, v6, v11, v12, m10, m11)
            v1 = (v1 + v6 + m10) % P; v12 = xr16(v12, v1)
            v11 = (v11 + v12) % P; v6 = xr12(v6, v11)
            v1 = (v1 + v6 + m11) % P; v12 = xr8(v12, v1)
            v11 = (v11 + v12) % P; v6 = xr7(v6, v11)
            -- G(v2, v7, v8, v13, m12, m13)
            v2 = (v2 + v7 + m12) % P; v13 = xr16(v13, v2)
            v8 = (v8 + v13) % P; v7 = xr12(v7, v8)
            v2 = (v2 + v7 + m13) % P; v13 = xr8(v13, v2)
            v8 = (v8 + v13) % P; v7 = xr7(v7, v8)
            -- G(v3, v4, v9, v14, m14, m15)
            v3 = (v3 + v4 + m14) % P; v14 = xr16(v14, v3)
            v9 = (v9 + v14) % P; v4 = xr12(v4, v9)
            v3 = (v3 + v4 + m15) % P; v14 = xr8(v14, v3)
            v9 = (v9 + v14) % P; v4 = xr7(v4, v9)
            m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15 =
                m2, m6, m3, m10, m7, m0, m4, m13, m1, m11, m12, m5, m9, m14, m15, m8
        end
        if full then
            out[9] = xr0(v8, cv[1]); out[10] = xr0(v9, cv[2])
            out[11] = xr0(v10, cv[3]); out[12] = xr0(v11, cv[4])
            out[13] = xr0(v12, cv[5]); out[14] = xr0(v13, cv[6])
            out[15] = xr0(v14, cv[7]); out[16] = xr0(v15, cv[8])
        end
        out[1] = xr0(v0, v8); out[2] = xr0(v1, v9)
        out[3] = xr0(v2, v10); out[4] = xr0(v3, v11)
        out[5] = xr0(v4, v12); out[6] = xr0(v5, v13)
        out[7] = xr0(v6, v14); out[8] = xr0(v7, v15)
    end
end

-- ---------------------------------------------------------------- the hasher
-- The tables M (a message block) and O (an output) are scratch space of the module. No code
-- between their fill and their use can run other code of the module.
local M, O = {}, {}

-- M[1..16] = the 16 little-endian words of the 64 bytes of s at p
local function loadBlock(s, p)
    for j = 1, 13, 4 do
        local a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3 = byte(s, p, p + 15)
        M[j] = a0 + a1 * 256 + a2 * 65536 + a3 * 16777216
        M[j + 1] = b0 + b1 * 256 + b2 * 65536 + b3 * 16777216
        M[j + 2] = c0 + c1 * 256 + c2 * 65536 + c3 * 16777216
        M[j + 3] = d0 + d1 * 256 + d2 * 65536 + d3 * 16777216
        p = p + 16
    end
end

-- The words of the 32-byte string key
local function keyWords(key)
    local w = {}
    for j = 1, 8 do
        local a, b, c, d = byte(key, 4 * j - 3, 4 * j)
        w[j] = a + b * 256 + c * 65536 + d * 16777216
    end
    return w
end

local Hasher = {}
Hasher.__index = Hasher

local function newHasher(key, flags)
    return setmetatable({
        key = key,                      -- the key words (IV, the key, or the context key)
        flags = flags,                  -- 0, KEYED_HASH, or a DERIVE_KEY flag
        cv = { key[1], key[2], key[3], key[4], key[5], key[6], key[7], key[8] }, -- of the chunk
        ctr = 0,                        -- the chunk counter
        blocks = 0,                     -- the blocks of the chunk that are compressed (0..15)
        buf = "",                       -- the bytes of the block that is not compressed yet
        stack = {},                     -- the chaining values of the subtrees, 8 words each
        depth = 0,                      -- the number of chaining values in stack
    }, Hasher)
end

-- Compress the block in M, which is not the last block of the input. When it is the 16th
-- block, it ends the chunk: push the chunk's chaining value and merge the complete subtrees
-- (section 5.1.2 of the BLAKE3 spec).
local function compressBlock(h)
    local cv, blocks = h.cv, h.blocks
    if blocks < 15 then
        compress(cv, M, h.ctr, 64, h.flags + (blocks == 0 and CHUNK_START or 0), cv, false)
        h.blocks = blocks + 1
        return
    end
    local flags = h.flags
    compress(cv, M, h.ctr, 64, flags + CHUNK_END, cv, false)
    local key, stack, depth = h.key, h.stack, h.depth
    local total = h.ctr + 1
    while total % 2 == 0 do
        -- the parent of the top of the stack (left) and cv (right)
        local base = 8 * (depth - 1)
        for j = 1, 8 do
            M[j] = stack[base + j]
            M[j + 8] = cv[j]
        end
        compress(key, M, 0, 64, flags + PARENT, cv, false)
        depth = depth - 1
        total = total / 2
    end
    local base = 8 * depth
    for j = 1, 8 do
        stack[base + j] = cv[j]
        cv[j] = key[j]
    end
    h.depth = depth + 1
    h.ctr = h.ctr + 1
    h.blocks = 0
end

function Hasher:update(data)
    if type(data) ~= "string" then error("blake3: the data is not a string", 2) end
    local n, pos = #data, 1
    local buf = self.buf
    while pos <= n do
        local have = #buf
        if have == 64 then
            -- more bytes follow, so this block is not the last
            loadBlock(buf, 1)
            compressBlock(self)
            buf, have = "", 0
        end
        if have == 0 then
            -- the blocks of data that have more bytes after them
            while n - pos >= 64 do
                loadBlock(data, pos)
                compressBlock(self)
                pos = pos + 64
            end
        end
        local take = 64 - have
        if take > n - pos + 1 then take = n - pos + 1 end
        buf = buf .. sub(data, pos, pos + take - 1)
        pos = pos + take
    end
    self.buf = buf
    return self
end

local function checkLen(outLen)
    if outLen == nil then return 32 end
    if type(outLen) ~= "number" or outLen < 0 or outLen ~= floor(outLen) or outLen >= 2 ^ 53 then
        error("blake3: the output length is not a whole number from 0 up", 3)
    end
    return outLen
end

-- Scratch space of finalize: the input chaining value, the block and the bytes of the output
local FCV, FBLOCK, W = {}, {}, {}

function Hasher:finalize(outLen)
    outLen = checkLen(outLen)
    -- the output of the current chunk: its last block, padded with zeros
    local buf = self.buf
    loadBlock(buf .. rep("\0", 64 - #buf), 1)
    local cv, inCv, block = self.cv, FCV, FBLOCK
    for j = 1, 8 do inCv[j] = cv[j] end
    for j = 1, 16 do block[j] = M[j] end
    local ctr, blockLen = self.ctr, #buf
    local flags = self.flags + (self.blocks == 0 and CHUNK_START or 0) + CHUNK_END
    -- the parents along the right edge of the tree, up to the root
    local key, stack = self.key, self.stack
    for k = self.depth, 1, -1 do
        compress(inCv, block, ctr, blockLen, flags, O, false)
        local base = 8 * (k - 1)
        for j = 1, 8 do
            block[j] = stack[base + j]
            block[j + 8] = O[j]
            inCv[j] = key[j]
        end
        ctr, blockLen, flags = 0, 64, self.flags + PARENT
    end
    -- the root output: 64 bytes for each value of the output block counter
    flags = flags + ROOT
    local w = W
    local blocks = floor((outLen + 63) / 64)
    local parts = blocks > 1 and {} or nil
    local last = ""
    for counter = 0, blocks - 1 do
        compress(inCv, block, counter, blockLen, flags, O, true)
        for j = 1, 16 do
            local x = O[j]
            local b0 = x % 256
            x = (x - b0) / 256
            local b1 = x % 256
            x = (x - b1) / 256
            local b2 = x % 256
            w[4 * j - 3], w[4 * j - 2], w[4 * j - 1], w[4 * j] = b0, b1, b2, (x - b2) / 256
        end
        last = char(unpack(w, 1, 64))
        if parts then parts[counter + 1] = last end
    end
    local out = parts and concat(parts) or last
    if #out > outLen then out = sub(out, 1, outLen) end
    return out
end

-- ---------------------------------------------------------------- the API
function Blake3.new()
    return newHasher(IV, 0)
end

function Blake3.newKeyed(key)
    if type(key) ~= "string" or #key ~= 32 then error("blake3: the key is not 32 bytes", 2) end
    return newHasher(keyWords(key), KEYED_HASH)
end

function Blake3.newDeriveKey(context)
    if type(context) ~= "string" then error("blake3: the context is not a string", 2) end
    local contextKey = newHasher(IV, DERIVE_KEY_CONTEXT):update(context):finalize(32)
    return newHasher(keyWords(contextKey), DERIVE_KEY_MATERIAL)
end

function Blake3.hash(data, outLen)
    if type(data) ~= "string" then error("blake3: the data is not a string", 2) end
    outLen = checkLen(outLen)
    return newHasher(IV, 0):update(data):finalize(outLen)
end

function Blake3.keyedHash(key, data, outLen)
    if type(key) ~= "string" or #key ~= 32 then error("blake3: the key is not 32 bytes", 2) end
    if type(data) ~= "string" then error("blake3: the data is not a string", 2) end
    outLen = checkLen(outLen)
    return newHasher(keyWords(key), KEYED_HASH):update(data):finalize(outLen)
end

function Blake3.deriveKey(context, material, outLen)
    if type(context) ~= "string" then error("blake3: the context is not a string", 2) end
    if type(material) ~= "string" then error("blake3: the key material is not a string", 2) end
    outLen = checkLen(outLen)
    return Blake3.newDeriveKey(context):update(material):finalize(outLen)
end

function Blake3.hex(bytes)
    return (bytes:gsub(".", function(c) return format("%02x", byte(c)) end))
end

-- ---------------------------------------------------------------- the backend
-- The self-test: the hash of "" and the hash of 1025 bytes i % 251 (test_vectors.json).
local function selfTest()
    if Blake3.hex(Blake3.hash("")) ~=
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" then
        return false
    end
    local t = {}
    for i = 0, 1024 do t[i + 1] = char(i % 251) end
    return Blake3.hex(Blake3.hash(concat(t), 40)) ==
        "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444f4c4a22b4b399155"
end

function Blake3._use(name, bitTable)
    local f
    if name == "bit" then
        bitTable = bitTable or bit
        f = type(bitTable) == "table" and makeBitCompress(bitTable) or nil
    elseif name == "lua" then
        f = makeLuaCompress()
    else
        error("blake3: no backend " .. tostring(name), 2)
    end
    if not f then return false end
    local oldCompress, oldName = compress, Blake3.BACKEND
    compress = f
    Blake3.BACKEND = name
    local ok, good = pcall(selfTest)
    if ok and good then return true end
    -- (a failed backend does not stay: the one before it comes back)
    compress, Blake3.BACKEND = oldCompress, oldName
    return false
end

if not (type(bit) == "table" and Blake3._use("bit", bit)) then
    if not Blake3._use("lua") then error("blake3: the self-test fails", 0) end
end

return Blake3
