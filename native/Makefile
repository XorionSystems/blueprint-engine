# bp-native: zero-dependency build (Apple Clang 21 / g++ 13). `make -C native <target>`
CXX      ?= c++
STD      := -std=c++23 -Wall -Wextra -Werror -fvisibility=hidden -fvisibility-inlines-hidden
INC      := -Iinclude
SRC      := $(wildcard src/*.cpp) tests/test_core_parity.cpp
BUILD    := build
BIN      := $(BUILD)/bp-native
UNAME    := $(shell uname -s)
STRIP    := $(if $(filter Darwin,$(UNAME)),strip -x,strip)

.PHONY: all test asan release parity clean
all: $(BIN)
$(BIN): $(SRC) $(wildcard include/bp/*.hpp)
	@mkdir -p $(BUILD)
	$(CXX) $(STD) $(INC) -O1 -g $(SRC) -o $@
test: all
	$(BIN) self-test
asan:
	@mkdir -p $(BUILD)
	$(CXX) $(STD) $(INC) -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer $(SRC) -o $(BUILD)/bp-native-asan
	$(BUILD)/bp-native-asan self-test
release:
	@mkdir -p $(BUILD)
	$(CXX) $(STD) $(INC) -O2 -DNDEBUG -fstack-protector-strong $(SRC) -o $(BIN)
	$(STRIP) $(BIN)
parity: release
	cd .. && bun native/tests/diff_parity.ts
clean:
	rm -rf $(BUILD)
