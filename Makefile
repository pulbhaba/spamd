# spamd - static build against llama.cpp and libcurl.
#
#   make llama    # one-time: build llama.cpp static libs (needs cmake, C++ toolchain)
#   make          # build ./spamd
#   make check    # unit tests under ASan + UBSan (needs libcurl headers)
#
# LLAMA_DIR must point at a llama.cpp checkout (the Dockerfile pins a tag).

CC       ?= gcc
CXX      ?= g++
LLAMA_DIR   ?= third_party/llama.cpp
LLAMA_BUILD ?= $(LLAMA_DIR)/build

# GCC < 14 only knows the pre-release spelling of C23.
STD := $(shell echo | $(CC) -std=c23 -x c -fsyntax-only - >/dev/null 2>&1 && echo c23 || echo c2x)

WARN    := -std=$(STD) -D_DEFAULT_SOURCE -Wall -Wextra -Werror
CFLAGS  ?= -O2
CFLAGS  += $(WARN) -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -Isrc \
           -isystem $(LLAMA_DIR)/include -isystem $(LLAMA_DIR)/ggml/include \
           $(shell pkg-config --cflags libcurl)

LDFLAGS += -static-pie -Wl,-z,relro,-z,now,-z,stack-size=2097152 \
           -L$(LLAMA_BUILD)/src -L$(LLAMA_BUILD)/ggml/src
LDLIBS  += -lllama -lggml -lggml-cpu -lggml-base \
           $(shell pkg-config --static --libs libcurl) -lstdc++ -lm -lpthread

SRCS := util config mime json http sha256 oauth imap seen bayes llm spamd
OBJS := $(SRCS:%=build/%.o)

spamd: $(OBJS)
	$(CXX) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)
	strip $@

build/%.o: src/%.c $(wildcard src/*.h) | build
	$(CC) $(CFLAGS) -c -o $@ $<

build:
	mkdir -p build

# --- tests: pure modules + imap/oauth helpers, no llama.cpp needed ----------
TEST_SRCS  := src/util.c src/config.c src/mime.c src/json.c src/http.c src/sha256.c \
              src/oauth.c src/imap.c src/seen.c src/bayes.c tests/test_main.c
TEST_FLAGS := $(WARN) -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all \
              -Isrc $(shell pkg-config --cflags libcurl)

build/test_main: $(TEST_SRCS) $(wildcard src/*.h) | build
	$(CC) $(TEST_FLAGS) -o $@ $(TEST_SRCS) $(shell pkg-config --libs libcurl) -lm

check: build/test_main
	./build/test_main

# Optional: libFuzzer harness for the MIME parser (needs clang).
fuzz: tests/fuzz_mime.c src/mime.c src/util.c | build
	clang $(WARN) -g -O1 -fsanitize=fuzzer,address,undefined -Isrc -o build/fuzz_mime $^

llama:
	cmake -S $(LLAMA_DIR) -B $(LLAMA_BUILD) -DCMAKE_BUILD_TYPE=Release \
	      -DBUILD_SHARED_LIBS=OFF -DGGML_NATIVE=OFF -DGGML_OPENMP=OFF \
	      -DLLAMA_CURL=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF \
	      -DLLAMA_BUILD_SERVER=OFF -DLLAMA_BUILD_TOOLS=OFF
	cmake --build $(LLAMA_BUILD) --config Release -j$$(nproc) --target llama

clean:
	rm -rf build spamd

.PHONY: check fuzz llama clean
