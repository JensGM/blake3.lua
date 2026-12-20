# The tests of blake3.lua.
#
#   make test     the tests (tests/run.lua) with $(LUA): Lua 5.1, the game's Lua, or LuaJIT
#   make bench    the speed of each backend (tests/bench.lua) with $(LUA)
#
# For LuaJIT with the JIT compiler off: make bench LUA="luajit -joff"

LUA ?= lua5.1

.PHONY: all test bench

all: test

test:
	$(LUA) tests/run.lua

bench:
	$(LUA) tests/bench.lua
