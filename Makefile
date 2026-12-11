# spamd - static build against llama.cpp and libcurl.
#
#   make llama    # one-time: build llama.cpp static libs (needs cmake, C++ toolchain)
#   make          # build ./spamd
#
# LLAMA_DIR must point at a llama.cpp checkout.

CC       ?= gcc
CXX      ?= g++
LLAMA_DIR   ?= third_party/llama.cpp
LLAMA_BUILD ?= $(LLAMA_DIR)/build

# GCC < 14 only knows the pre-release spelling of C23.
STD := $(shell echo | $(CC) -std=c23 -x c -fsyntax-only - >/dev/null 2>&1 && echo c23 || echo c2x)

CFLAGS  ?= -O2
CFLAGS  += -std=$(STD) -D_DEFAULT_SOURCE \
           -Wall -Wextra -Werror -fstack-protector-strong \
           -D_FORTIFY_SOURCE=2 -fPIE \
           -isystem $(LLAMA_DIR)/include -isystem $(LLAMA_DIR)/ggml/include \
           $(shell pkg-config --cflags libcurl)

LDFLAGS += -static-pie -Wl,-z,relro,-z,now,-z,stack-size=2097152 \
           -L$(LLAMA_BUILD)/src -L$(LLAMA_BUILD)/ggml/src
LDLIBS  += -lllama -lggml -lggml-cpu -lggml-base \
           $(shell pkg-config --static --libs libcurl) -lstdc++ -lm -lpthread

spamd: main.o
	$(CXX) $(LDFLAGS) -o $@ main.o $(LDLIBS)
	strip $@

main.o: main.c
	$(CC) $(CFLAGS) -c -o $@ main.c

llama:
	cmake -S $(LLAMA_DIR) -B $(LLAMA_BUILD) -DCMAKE_BUILD_TYPE=Release \
	      -DBUILD_SHARED_LIBS=OFF -DGGML_NATIVE=OFF -DGGML_OPENMP=OFF \
	      -DLLAMA_CURL=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF \
	      -DLLAMA_BUILD_SERVER=OFF -DLLAMA_BUILD_TOOLS=OFF
	cmake --build $(LLAMA_BUILD) --config Release -j$$(nproc) --target llama

.PHONY: llama
