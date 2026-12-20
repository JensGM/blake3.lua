# blake3.lua

The BLAKE3 hash function in plain Lua 5.1, for World of Warcraft addons. It is a port to Lua of
the BLAKE3 reference implementation.

It needs no C. It uses the game's `bit` library when that library gives correct results. If not,
it uses only Lua arithmetic. It runs in the game, in Lua 5.1 and in LuaJIT. Its outputs are the
same as the outputs of the official test vectors.

## Credit and licence

BLAKE3 is by Jack O'Connor, Jean-Philippe Aumasson, Samuel Neves and Zooko Wilcox-O'Hearn
(https://github.com/BLAKE3-team/BLAKE3). This code follows the reference implementation,
`reference_impl/reference_impl.rs` of that repository. blake3.lua is not an official BLAKE3
release. The BLAKE3 team does not endorse it.

The licence is CC0 1.0: the work is released into the public domain (`LICENSE`). BLAKE3 itself
is released into the public domain with CC0 1.0, and is also available under Apache 2.0 or
Apache 2.0 with LLVM exceptions. This port uses the CC0 1.0 terms only.

## Use

In an addon, list the file in the `.toc`. The file puts the module in the addon's namespace. It
makes no global name.

```
Libs\BLAKE3\blake3.lua
MyAddon.lua
```

```lua
local _, ns = ...
local Blake3 = ns.Blake3

local digest = Blake3.hash(text)          -- 32 raw bytes
local id = Blake3.hex(Blake3.hash(text, 16)) -- 16 bytes as 32 hexadecimal characters

local h = Blake3.new()
h:update(part1)
h:update(part2)
local same = h:finalize()                 -- the hash of part1 .. part2
```

Outside the game, `local Blake3 = dofile("blake3.lua")`.

## API

All inputs and outputs are Lua strings of bytes. `outLen` is the number of output bytes. It is a
whole number from 0 up. The default is 32. BLAKE3 is an extendable output function: a shorter
output is the start of a longer output. The tests check an output of 2^20 bytes.

| Function | Gives |
|---|---|
| `Blake3.hash(data, outLen)` | The hash of `data`. |
| `Blake3.keyedHash(key, data, outLen)` | The keyed hash of `data`. `key` is a string of 32 bytes. |
| `Blake3.deriveKey(context, material, outLen)` | A key from the key material `material`. `context` is a fixed text that is unique to the application. |
| `Blake3.hex(bytes)` | The bytes as lower-case hexadecimal text. |
| `Blake3.new()` | An incremental hasher for `hash`. |
| `Blake3.newKeyed(key)` | An incremental hasher for `keyedHash`. |
| `Blake3.newDeriveKey(context)` | An incremental hasher for `deriveKey`. |
| `h:update(data)` | Adds `data` to the hasher. It returns `h`. |
| `h:finalize(outLen)` | The output for all the data so far. It does not change `h`. You can call `update` again after it. |
| `Blake3.VERSION` | The version of the library (`"1.0.0"`). |
| `Blake3.BACKEND` | The backend in use: `"bit"` or `"lua"`. |

A wrong argument (a key that is not 32 bytes, data that is not a string, a bad `outLen`) raises
an error with a short text.

## Backends and the bit library

Lua 5.1 has no integer type and no bit operators. All numbers are doubles. Each 32-bit word is a
number from 0 to 2^32-1. The chunk counter is one number, exact up to 2^53. The code splits it
into a low word and a high word with `% 2^32`.

The WoW client has a global `bit` table (`band`, `bor`, `bxor`, `lshift`, `rshift`, ...). Its
documentation does not tell if its results are signed or unsigned 32-bit numbers. LuaJIT's `bit`
gives signed results. Thus the code is correct for both:

- The `"bit"` backend uses only `bit.bxor`. It reduces each sum and each result of `bxor` with
  `% 2^32`. A rotation is a division and a multiplication. In PUC Lua 5.1 this was faster than
  `rshift`, `lshift` and `bor` (14 µs against 21 µs for one compression, with Lua BitOp).
- The `"lua"` backend uses no bit library. A xor uses a table of 65536 byte pairs. The file
  makes this table only when it uses this backend. The table uses about 1 MB.

At load, the file hashes two known inputs with the `"bit"` backend. It uses the `"lua"` backend
when there is no `bit` table, when a result is wrong, or when a call raises an error.
`Blake3.BACKEND` tells which backend is in use. `Blake3._use(name, bitTable)` selects a backend
for the tests. It returns `true` when the self-test passes.

## Tests

```
make test                    # tests/run.lua with lua5.1
make test LUA=luajit         # with LuaJIT
make bench                   # tests/bench.lua: the speed of each backend
make bench LUA="luajit -joff"
```

`tests/run.lua` checks all 35 cases of the official test vectors, `tests/test_vectors.json`
(from the BLAKE3 repository, commit `3d2992d47ca48a023da9f20dd458d1dadc3ab895`; see
`tests/test_vectors.NOTICE`). For each case it checks:

- the 131-byte outputs of `hash`, `keyedHash` and `deriveKey`, and their first 32 bytes;
- the incremental hasher, with pieces of 1, 63, 64, 65, 1023, 1024 and 1025 bytes, and with
  mixed sizes;
- `finalize` in the middle of the data, then more `update`;
- shorter outputs as the start of the 131-byte output.

It runs all these checks with each backend:

| Backend | What it is |
|---|---|
| `bit` | The global `bit` of the interpreter, when there is one (LuaJIT: signed results). |
| `bit-unsigned` | A `bit` table in pure Lua with results from 0 to 2^32-1, as a WoW-like library with unsigned results. |
| `bit-signed` | A `bit` table in pure Lua with results from -2^31 to 2^31-1. |
| `lua` | The fallback with no bit library. |

It also checks the choice of the backend at load, an output of 2^20 bytes and the errors. The
last 32 bytes of the 2^20-byte output come from the Python package `blake3` (the Rust
implementation), not from the test vectors.

Results on 20 Dec 2026: 3805 checks pass with LuaJIT 2.1 (4 backends), 2861 with PUC Lua 5.1.5
(3 backends; no global `bit`), and 3805 with PUC Lua 5.1.5 and Lua BitOp loaded as `bit`.

## Speed

Measured with `tests/bench.lua` on 20 Dec 2026, on an Intel Xeon processor at 2.30 GHz (a cloud
virtual machine, one thread). The time is CPU time (`os.clock`). "Compression" is the time to
hash 1 MiB, divided by its 17407 compressions. Each record is a different text of the given
length. The `bit` backend of PUC Lua 5.1.5 uses Lua BitOp 1.0.2 (signed results), because PUC Lua
has no `bit` library of its own. The game's `bit` library can have a different speed.

| Lua | Backend | Compression | 1,000 × 60 B | 1,000 × 300 B | 1,000 × 1,600 B | 8,192 × 300 B |
|---|---|---|---|---|---|---|
| PUC Lua 5.1.5 | bit | 13.8 µs | 0.018 s | 0.074 s | 0.365 s | 0.608 s |
| PUC Lua 5.1.5 | lua | 49.4 µs | 0.055 s | 0.252 s | 1.288 s | 2.163 s |
| LuaJIT 2.1, `-joff` | bit | 9.8 µs | 0.012 s | 0.055 s | 0.291 s | 0.427 s |
| LuaJIT 2.1, `-joff` | lua | 26.3 µs | 0.029 s | 0.136 s | 0.685 s | 1.116 s |
