<!-- unleashedapi -->
<p align="center">
  <a href="https://unleashedapi.com/?utm_source=github&utm_medium=readme&utm_campaign=stonedmodder&utm_content=ChronicInjector">
    <img src="https://raw.githubusercontent.com/StonedModder/unleashedapi/main/assets/banner.png" alt="UnleashedAPI — uncensored OpenAI-compatible AI API. Free to start." width="100%">
  </a><br>
  <a href="https://unleashedapi.com/?utm_source=github&utm_medium=readme&utm_campaign=stonedmodder&utm_content=ChronicInjector"><strong>UnleashedAPI</strong></a> — uncensored OpenAI-compatible models. Free to start, no prompt logging.
</p>

# ChronicInjector

ChronicInjector is a standalone payload for a jailbroken PS5 that loads an `.sprx` plugin into a game that is already running, and starts it. You send it to elfldr on port 9021 the same way you send any other payload, then drive it over a small text protocol on port 9188. It needs no HEN, no Toolbox and nothing else resident on the console.

It is a renamed and modified version of **sprxinj** by BlackBearReloaded. The load mechanism and most of this code come from that project. See [Credits](#credits-and-licence).

### Support

Questions and releases are on Discord. Tips use the same Bitcoin, Patreon, and Lightning codes as Ghostcontrol.

<p align="center">
  <a href="https://discord.gg/4qnxTfXr8E"><img src="media/qr/discord.png" alt="Discord QR" width="120" /></a>
  &nbsp;&nbsp;&nbsp;
  <img src="media/qr/btc.png" alt="Bitcoin QR" width="120" />
  &nbsp;&nbsp;&nbsp;
  <a href="https://www.patreon.com/c/u4772250"><img src="media/qr/patreon.png" alt="Patreon QR" width="120" /></a>
  &nbsp;&nbsp;&nbsp;
  <img src="media/qr/lightning.png" alt="Lightning QR" width="120" />
</p>

| | |
|---|---|
| **Discord** | [discord.gg/4qnxTfXr8E](https://discord.gg/4qnxTfXr8E) |
| **Bitcoin** | `bc1qa9zfgnccajsw8vg7k287qz5a7apf8pefj5jjx5` |
| **Patreon** | [patreon.com/c/u4772250](https://www.patreon.com/c/u4772250) |
| **Lightning** | Scan the Lightning QR above |

## Why it exists

Loading a plugin into a running game normally means installing a whole toolkit: HEN, a menu, automount, a service. If all you want is "put this `.sprx` into this title and start it", that is a lot of moving parts to keep working across firmware updates.

ChronicInjector is the single step on its own. It is generic. Nothing in it knows about any particular game. Which plugins belong to which title is a catalogue you edit, and the payload just applies it.

It also keeps the plugin set on the console instead of inside a menu, so the same catalogue can be driven from a phone, a PC, or a script on the LAN.

## How it works

This is the `libhijacker` mechanism, without the HEN around it:

1. Find the running game's process by title id.
2. `ptrace`-attach to it and save the thread state.
3. Resolve the game's own `sceKernelLoadStartModule` and `pthread_create` through the jailbreak's kernel read/write, by NID. Nothing is resolved against fixed per-firmware offsets.
4. Map three pages in the game, stage the plugin path and a 59-byte loader stub in them, then call `pthread_create` on that stub. `module_start` runs on the new thread.
5. Poll the game's module table until the plugin's basename shows up, which is the identity check. A non-negative return value from the loader is not treated as success on its own.
6. Detach and leave the game as it was.

No game code is patched. The only thing written into the game is memory the payload mapped itself.

The load runs as a transaction (`load_transaction.hpp`). If any step fails, the payload unwinds in reverse order and detaches. If a remote thread may already exist, the transaction is marked uncertain instead of retried, and the payload stays fail-closed until the game is restarted. That is deliberate: a duplicate load is worse than a refused one.

`INJECT <title> dry` does everything up to the call and then backs out. Use it to check that a title can be hijacked on new hardware before you let it load anything.

## Requirements

- A jailbroken console with elfldr listening on port 9021.
- Kernel read/write available to payloads, which is what elfldr-based jailbreaks give you.
- The payload runs as uid 0 with full capabilities. It sets this up itself on start and refuses to listen if that fails.

**Use it on hardware you own.** A plugin is ordinary code that the game then runs with the game's privileges. The payload loads exactly what the catalogue names and never fetches anything from off the console.

## Build

You need the [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk).

```sh
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
make
```

Output is `build/chronicinjector.elf`. See [BUILD.md](BUILD.md) for the details and for deployment.

## Deploy

Send the ELF to elfldr:

```sh
nc -q0 192.168.1.100 9021 < build/chronicinjector.elf
```

The payload starts, opens `127.0.0.1:9188`, and writes `/data/sprx-inject/sprxinj.log`. If a previous build still holds the port, the new one asks it to quit and takes over. If the old one refuses, the new one listens on the next free port instead of going dark.

## Catalogue

`/data/sprx-inject/catalog.ini`, same shape as HyperHEN's `sprx/catalog.ini`, so an existing one carries over:

```ini
[PPSA01234]
plugin = overlay.sprx       ; a bare name resolves under /data/sprx-inject/plugins
plugin = /data/mods/x.prx   ; an absolute path is used as given
enabled = 1
```

Plugins load in the order listed. Unknown keys are kept when the file is rewritten, so hand edits are not lost.

## Control protocol

One text command per connection on `127.0.0.1:9188`. Replies are `ok`, `error <reason>`, or a block of lines.

```
PING                          pong sprxinj <version> <build>
STATUS                        key=value lines: watching, game, game_pid, catalogue size, loaded modules
CATALOG                       one line per title: TITLEID \t a.sprx \t b.sprx ...
PLUGINS                       files present in /data/sprx-inject/plugins, one per line
ADD <TITLE> <file.sprx>       add a plugin to a title and save the catalogue
REMOVE <TITLE> [<file>]       drop one plugin, or the whole title
ENABLE <TITLE> on|off         turn a title's entries on or off without deleting them
INJECT <TITLE>|now [dry]      load a title's plugins now ("now" means whatever game is running)
LIST                          modules currently loaded in the running game: handle \t path
WATCH on|off                  load a game's plugins automatically when it starts
EJECT <TITLE> <handle>        stop and unload a plugin by handle
KILLGAME                      terminate the running game process
QUIT                          stop the payload
```

`INJECT <title> dry` runs the whole transaction up to the remote call and then unwinds. Nothing is loaded. That is the check to run first on firmware you have not tried.

`KILLGAME` attaches to the running game and detaches with `SIGKILL`, which is how a tracer ends its tracee. It is there so a script can restart a title without a human at the pad; the console's own close-game path is still the right way when someone is using it.

Two diagnostic commands exist for bring-up on new firmware: `PROCS` dumps the kernel process table as `pid<TAB>comm<TAB>title<TAB>path`, which shows how the discovery rule sees a running game, and `GATE` reports the image range and version gate of the running title.

Try it from the console with `printf 'STATUS\n' | nc 127.0.0.1 9188`, or from your machine if the dev port is on.

Two details that matter:

- `PING` still answers `pong sprxinj ...`. That string is the protocol identity, not the project name. It is kept so existing clients keep working.
- If `/data/sprx-inject/dev-remote` exists, the payload also listens on the LAN on port 9189. That is a development switch. Anyone on the network can load plugins into your running game while it is present, so remove the file when you are done.

## Status

The load path has been exercised on firmware 13.60. That is the only firmware it has run on. Other firmware is untested, not known broken; the mechanism avoids per-firmware offsets, but the process discovery and the module table walk have only been seen working on 13.60. If you try another version, run `INJECT <title> dry` first and check the log.

Ejection is best effort. `sceKernelStopUnloadModule` on a plugin that spawned threads or holds resources may not return cleanly, and the payload will not retry a load after an uncertain result.

## Credits and licence

ChronicInjector is derived from **sprxinj** by **BlackBearReloaded**, which is the original work and the source of the load mechanism in `hijack.cpp`, `load_transaction.hpp` and `remote_frame.hpp`. The upstream copyright notice is kept in every file that carries it.

Changes in this repository, relative to upstream sprxinj:


- Added and reworked the catalogue handling: title validation, path escaping checks, ordered plugins, preservation of unknown keys on rewrite.
- Added the control protocol surface described above, including `WATCH`, `EJECT` and `LIST`.
- Bug fixes in the load transaction: explicit page ownership rollback, module-table identity check instead of trusting the loader return value, and a fail-closed state after an uncertain remote call.
- Build changes: a plain `make` against the payload SDK, with the build id stamped in so a new payload can take over from an older one.

Upstream itself credits the HYPERHEN / OnionHEN work; `load_transaction.hpp` notes it is derived from OnionHEN / LightningMods `ptrace_sprx_runtime.cpp`.

This program is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License, version 3 or later**, as published by the Free Software Foundation. It is distributed in the hope that it will be useful, but **without any warranty**, without even the implied warranty of merchantability or fitness for a particular purpose. See [LICENSE](LICENSE) for the full text.

Because this is a derivative of a GPL-3.0-or-later work, any distribution of this code or of a binary built from it must stay under GPL-3.0-or-later and must keep the upstream attribution. Do not relicense it.
