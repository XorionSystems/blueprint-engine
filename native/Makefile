# bp-native: `make -C native <target>`. Apple Clang 21 / g++ 13. SQLite is linked STATICALLY (>= 3.51.3 enforced at runtime).
#   BP_SQLITE_PREFIX=<dir with include/sqlite3.h + lib/libsqlite3.a>   (default: /opt/homebrew/opt/sqlite if present)
#   SQLITE_AMALGAMATION=<path/to/sqlite3.c>                            (compiled with FTS5, no -Werror)
CXX      ?= c++
CC       ?= cc
STD      := -std=c++23 -Wall -Wextra -Werror -fvisibility=hidden -fvisibility-inlines-hidden
INC      := -Iinclude
SRC      := $(wildcard src/*.cpp) tests/test_core_parity.cpp tests/test_sqlite_retriever.cpp tests/test_mcp_stdio.cpp tests/test_sandbox_scip.cpp
BUILD    := build
BIN      := $(BUILD)/bp-native
UNAME    := $(shell uname -s)
STRIP    := $(if $(filter Darwin,$(UNAME)),strip -x,strip)
SQLITE_DEFS := -DSQLITE_ENABLE_FTS5 -DSQLITE_THREADSAFE=1
ifneq ($(SQLITE_AMALGAMATION),)
  SQL_DIR  := $(dir $(SQLITE_AMALGAMATION))
  SQL_INC  := -I$(SQL_DIR)
  SQL_OBJ  := $(BUILD)/sqlite3.o
  SQL_LIBS := $(SQL_OBJ) -lpthread -lm $(if $(filter Linux,$(UNAME)),-ldl)
else
  BP_SQLITE_PREFIX ?= $(firstword $(wildcard /opt/homebrew/opt/sqlite /usr/local/opt/sqlite))
  ifeq ($(BP_SQLITE_PREFIX),)
    $(error set BP_SQLITE_PREFIX or SQLITE_AMALGAMATION (SQLite >= 3.51.3 with FTS5))
  endif
  SQL_INC  := -I$(BP_SQLITE_PREFIX)/include
  SQL_OBJ  :=
  SQL_LIBS := $(BP_SQLITE_PREFIX)/lib/libsqlite3.a -lz -lpthread -lm $(if $(filter Linux,$(UNAME)),-ldl)
endif
DEPS := $(SRC) $(wildcard include/bp/*.hpp) $(SQL_OBJ)

.PHONY: all test asan tsan release parity clean
all: $(BIN)
$(BUILD)/sqlite3.o: $(SQLITE_AMALGAMATION)
	@mkdir -p $(BUILD)
	$(CC) -O2 $(SQLITE_DEFS) -w -c $< -o $@
$(BIN): $(DEPS)
	@mkdir -p $(BUILD)
	$(CXX) $(STD) $(INC) $(SQL_INC) -O1 -g $(SRC) $(SQL_LIBS) -o $@
test: all
	$(BIN) self-test && $(BIN) retriever-test && $(BIN) mcp-test && $(BIN) sandbox-scip-test
asan: $(SQL_OBJ)
	@mkdir -p $(BUILD)
	$(CXX) $(STD) $(INC) $(SQL_INC) -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer $(SRC) $(SQL_LIBS) -o $(BUILD)/bp-native-asan
	$(BUILD)/bp-native-asan self-test && $(BUILD)/bp-native-asan retriever-test && $(BUILD)/bp-native-asan mcp-test && $(BUILD)/bp-native-asan sandbox-scip-test
tsan: $(SQL_OBJ)
	@mkdir -p $(BUILD)
	$(CXX) $(STD) $(INC) $(SQL_INC) -O1 -g -fsanitize=thread -fno-omit-frame-pointer $(SRC) $(SQL_LIBS) -o $(BUILD)/bp-native-tsan
ifeq ($(UNAME),Linux)
	@if command -v setarch >/dev/null 2>&1; then setarch $(shell uname -m) -R env TSAN_OPTIONS=halt_on_error=1 $(BUILD)/bp-native-tsan retriever-test && setarch $(shell uname -m) -R env TSAN_OPTIONS=halt_on_error=1 $(BUILD)/bp-native-tsan mcp-test && setarch $(shell uname -m) -R env TSAN_OPTIONS=halt_on_error=1 $(BUILD)/bp-native-tsan sandbox-scip-test; else TSAN_OPTIONS=halt_on_error=1 $(BUILD)/bp-native-tsan retriever-test && TSAN_OPTIONS=halt_on_error=1 $(BUILD)/bp-native-tsan mcp-test && TSAN_OPTIONS=halt_on_error=1 $(BUILD)/bp-native-tsan sandbox-scip-test; fi
else
	TSAN_OPTIONS=halt_on_error=1 $(BUILD)/bp-native-tsan retriever-test && TSAN_OPTIONS=halt_on_error=1 $(BUILD)/bp-native-tsan mcp-test && TSAN_OPTIONS=halt_on_error=1 $(BUILD)/bp-native-tsan sandbox-scip-test
endif
release: $(SQL_OBJ)
	@mkdir -p $(BUILD)
	$(CXX) $(STD) $(INC) $(SQL_INC) -O2 -DNDEBUG -fstack-protector-strong $(SRC) $(SQL_LIBS) -o $(BIN)
	$(STRIP) $(BIN)
parity: release
	cd .. && bun native/tests/diff_parity.ts && bun native/tests/diff_retriever_parity.ts && bun native/tests/diff_mcp_parity.ts
clean:
	rm -rf $(BUILD)
