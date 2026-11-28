# ChronicVice injector: a standalone SPRX loader payload for PPSA38500.
#
# Derived from sprxinj (Copyright (C) 2026 BlackBearReloaded, GPL-3.0-or-later).
# The mechanism is firmware-independent: it resolves the game's own
# sceKernelLoadStartModule / scePthreadCreate by NID through the jailbreak's
# kernel R/W, so it does not carry per-firmware offsets.
PS5_HOST ?= 192.168.1.100
PS5_PORT ?= 9021

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined; export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk)
endif

ELF  := build/chronicinjector.elf
SRCS := injector/hijack.cpp injector/catalog.cpp injector/main.cpp

# A distinct build id per build lets a new payload take over a running one
# instead of refusing to start ("an sprxinj of this build is already running").
BUILD ?= $(shell date +%Y%m%d%H%M%S)

CFLAGS  := -Wall -Wextra -O2 -g -fno-exceptions -fno-rtti -DMAPVERSE_PAYLOAD \
           -DSPRXINJ_BUILD='"$(BUILD)"'
CXXFLAGS := $(CFLAGS) -std=c++20 -I.

all: $(ELF)

$(ELF): $(SRCS) $(wildcard injector/*.hpp)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -o $@ $(SRCS)

clean:
	rm -f $(ELF)

deploy: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $^

.PHONY: all clean deploy
