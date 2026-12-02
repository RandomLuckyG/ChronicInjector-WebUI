# ChronicInjector-WebUI: standalone PS5 SPRX injector payload with embedded Web UI Plugin Manager.
#
# Derived from sprxinj (Copyright (C) 2026 BlackBearReloaded, GPL-3.0-or-later).
# Output payload binary: dist/chronicInjector-webui.elf (process name: chronicinjector.elf)

# Default deployment target (9021 = elfldr, override PS5_PORT=9020 for OnionHEN onion_elfldr).
# The built .elf itself is port-agnostic and works across elfldr, onion_elfldr, and Payload Manager.
PS5_HOST ?= 192.168.1.100
PS5_PORT ?= 9021

BUILD ?= $(shell date +%Y%m%d%H%M%S)

ELF      := dist/chronicInjector-webui.elf
OBJ_DIR  := build/obj
C_SRCS   := injector/profiles.c injector/webui_server.c injector/app_installer.c injector/appdb.c
CPP_SRCS := injector/hijack.cpp injector/main.cpp
HEADERS  := $(wildcard injector/*.h injector/*.hpp)
ASSETS   := assets/param.json assets/icon0.png

C_OBJS      := $(patsubst injector/%.c,$(OBJ_DIR)/%.c.o,$(C_SRCS))
CPP_OBJS    := $(patsubst injector/%.cpp,$(OBJ_DIR)/%.cpp.o,$(CPP_SRCS))
SQLITE_OBJ  := $(OBJ_DIR)/sqlite3.c.o
OBJS        := $(C_OBJS) $(CPP_OBJS) $(SQLITE_OBJ)

# Allow `make host-test` and `make clean` without PS5_PAYLOAD_SDK installed.
NEED_SDK := 1
ifneq ($(filter clean host-test test,$(MAKECMDGOALS)),)
    ifeq ($(filter all deploy $(ELF),$(MAKECMDGOALS)),)
        NEED_SDK := 0
    endif
endif

ifeq ($(NEED_SDK),1)
    ifdef PS5_PAYLOAD_SDK
        include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
    else
        $(error PS5_PAYLOAD_SDK is undefined; export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk)
    endif
endif

COMMON_FLAGS := -Wall -Wextra -O2 -I. -DMAPVERSE_PAYLOAD -DSPRXINJ_BUILD='"$(BUILD)"'
CFLAGS       := $(COMMON_FLAGS) -std=c11
CXXFLAGS     := $(COMMON_FLAGS) -std=c++20 -fno-exceptions -fno-rtti
SQLITE_FLAGS := -Os -std=gnu11 -I. -DSQLITE_THREADSAFE=1 \
                -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_OMIT_DEPRECATED \
                -DSQLITE_OMIT_TCL_VARIABLE -DSQLITE_OMIT_UTF16 \
                -DSQLITE_OMIT_TRACE -DSQLITE_OMIT_PROGRESS_CALLBACK \
                -DSQLITE_OMIT_COMPLETE -DSQLITE_TEMP_STORE=3 \
                -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_DQS=0 -DHAVE_USLEEP=1
# Keep DT_NEEDED strictly to core universal PS5 runtime libs (libkernel_web, libSceLibcInternal, libSceNet).
# Optional system modules (libSceIpmi + libSceAppInstUtil) are loaded dynamically at runtime via dlopen/dlsym
# so startup never fails on firmware/loader differences (see ps5-payload-dev/sdk#26 and FW 12.00+ AppInstUtil).
PS5_LIBS     :=
LDFLAGS      ?=

all: $(ELF)

$(SQLITE_OBJ): third_party/sqlite3.c third_party/sqlite3.h
	@mkdir -p $(dir $@)
	$(CC) $(SQLITE_FLAGS) -c -o $@ $<

$(OBJ_DIR)/app_installer.c.o: injector/app_installer.c $(HEADERS) $(ASSETS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

$(OBJ_DIR)/%.c.o: injector/%.c $(HEADERS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

$(OBJ_DIR)/%.cpp.o: injector/%.cpp $(HEADERS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c -o $@ $<

$(ELF): $(OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(PS5_LIBS)
	$(STRIP) --strip-all $@

# Host-side mock test binary (Linux / WSL)
HOST_CC      ?= gcc
HOST_CXX     ?= g++
HOST_BIN     := build/chronicInjector-webui_test
HOST_FLAGS   := -Wall -Wextra -O2 -g -I. -DMOCK_PS5 -DSPRXINJ_BUILD='"test"'

host-test:
	@mkdir -p build/host_obj
	$(HOST_CC)  $(SQLITE_FLAGS) -c -o build/host_obj/sqlite3.o third_party/sqlite3.c
	$(HOST_CC)  $(HOST_FLAGS) -std=c11   -c -o build/host_obj/profiles.o      injector/profiles.c
	$(HOST_CC)  $(HOST_FLAGS) -std=c11   -c -o build/host_obj/webui_server.o  injector/webui_server.c
	$(HOST_CC)  $(HOST_FLAGS) -std=c11   -c -o build/host_obj/app_installer.o injector/app_installer.c
	$(HOST_CC)  $(HOST_FLAGS) -std=c11   -c -o build/host_obj/appdb.o         injector/appdb.c
	$(HOST_CXX) $(HOST_FLAGS) -std=c++20 -fno-exceptions -fno-rtti -c -o build/host_obj/hijack.o  injector/hijack.cpp
	$(HOST_CXX) $(HOST_FLAGS) -std=c++20 -fno-exceptions -fno-rtti -c -o build/host_obj/main.o    injector/main.cpp
	$(HOST_CXX) $(HOST_FLAGS) -std=c++20 -o $(HOST_BIN) \
		build/host_obj/profiles.o build/host_obj/webui_server.o \
		build/host_obj/app_installer.o build/host_obj/appdb.o build/host_obj/sqlite3.o \
		build/host_obj/hijack.o build/host_obj/main.o -lpthread

test:
	python3 tests/test_suite.py

clean:
	rm -rf build dist/chronicInjector-webui.elf

deploy: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $^

.PHONY: all clean deploy host-test test
