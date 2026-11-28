# Building ChronicInjector

## What you need

- A Linux host (or WSL) with the [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk) unpacked somewhere, usually `/opt/ps5-payload-sdk`.
- `make`, and `clang`/`ld` from the SDK. The SDK ships them under `toolchain/bin`.
- Optional, for deploying: `netcat`.

Nothing else. No cmake, no submodules.

## Build

```sh
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
make
```

The Makefile includes `$(PS5_PAYLOAD_SDK)/toolchain/prospero.mk` and errors out early if the variable is unset, so you get a clear message instead of a wall of missing-header errors.

Output:

```
build/chronicinjector.elf
```

That ELF is the whole payload. It is self-contained; there is no data file to copy alongside it.

Sources compiled: `injector/main.cpp`, `injector/hijack.cpp`, `injector/catalog.cpp`, with the headers beside them. The include paths are written as `injector/...`, so the sources stay in that directory. `-I.` puts the repo root on the include path.

Every build stamps a build id (`SPRXINJ_BUILD`, defaulting to a timestamp) into the binary. The payload uses it to tell "a copy of this exact build is already running" from "an older build is holding the port". If you rebuild and deploy, the new payload asks the old one to quit and takes over.

Clean:

```sh
make clean
```

## Deploy to elfldr

elfldr listens on port 9021 and takes a raw ELF over TCP.

```sh
nc -q0 <console-ip> 9021 < build/chronicinjector.elf
```

Or through the Makefile, which uses the SDK's deploy helper:

```sh
make deploy PS5_HOST=192.168.1.100
```

`PS5_HOST` defaults to `192.168.1.100` and `PS5_PORT` to `9021`; override them on the command line or in the environment.

elfldr also accepts a path or a URL as a one-line command instead of a streamed ELF, if the file is already on the console or reachable over HTTP:

```sh
echo "file:/data/chronicinjector.elf" | nc -q0 <console-ip> 9021
```

## After it starts

The payload logs to `/data/sprx-inject/sprxinj.log`. Check that first if it seems to have done nothing:

```sh
tail -f /data/sprx-inject/sprxinj.log
```

Then confirm the control port answers:

```sh
printf 'PING\n' | nc 127.0.0.1 9188
```

Expected reply:

```
pong sprxinj 1.0 <build-id>
```

If the port does not answer, the log will say why. The usual causes are the credential setup failing (the payload needs uid 0 and full caps, and refuses to listen without them) or another process holding 9188.

## Notes

- The payload is built for the console. `main.cpp` and `catalog.cpp` also compile on a PC without `-DMAPVERSE_PAYLOAD`, which is useful for exercising the catalogue parser and the protocol, but the injection path then reports "needs the console". There is no host target in the Makefile; drop the define from `CFLAGS` if you want that build.
