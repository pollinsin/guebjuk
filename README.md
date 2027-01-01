# r6smenu: SPRX → PS5 payload ELF

Input: `dfccfb8f-r6s_v7h.sprx` (module name `r6smenu`, original filename `r6s.elf`).
Output: `dist/r6smenu.elf` (PS5 payload, ps5-payload-sdk) carrying `dist/r6smenu.so` (the converted module).

## Rebuild

```sh
python3 tools/sprx2so.py IN.sprx dist/r6smenu.so --report dist/r6smenu.report.json
python3 tools/verify_so.py dist/r6smenu.so --orig IN.sprx
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk   # https://github.com/ps5-payload-dev/sdk/releases
make -C payload
```

## What the input is (parsed from the file, not assumed)

| Fact | Value | Unit |
|---|---|---|
| Container | SELF magic `4F 15 3D 1D`, 8 entries, **not encrypted, not compressed** | - |
| Inner ELF | `e_type 0xFE18` (ET_SCE_DYNAMIC), x86-64, 7 phdrs | - |
| Segments | RX `[0x0,0x40000)`, RELRO `[0x40000,0x4c000)`, RW `[0x4c000, +0x18d00)` | RVA |
| File offset = RVA + | `0x4000` for every segment | file offset |
| Exports | `module_start` @`0x2ae30`, `module_stop` @`0x2af80` + 3 unnamed | RVA |
| Imports | 15 libkernel, 2 libScePad, 1 libSceUserService | - |
| Raw `syscall` instructions in image | 0 (all OS access goes through the 18 imports) | - |

`module_start` only creates one thread (`scePthreadCreate`, thread entry RVA `0x2ae90`) and ignores its arguments.
`module_stop` joins it.

## Symbol names

NIDs are mapped to names **only if** `sha1(name + 518D64A635DED8C1E6B039B1C3E55230)[:8]`, byte-reversed and base64'd, reproduces
the NID (check: `sceKernelUsleep` → `1jfXLRVzisc`, which is present in the module). 20/23 resolved.
The 3 exports left unresolved are named `unresolved_nid_<NID>` (`u-ciNzatE-k` RVA `0x2b010`, `WGA79WXNdNA` `0x2b020`,
`Ll8Xl8vwc8E` `0x2b050`). They are not guessed. Pass more candidates with `--names file.txt`.

## What the conversion does

Only the container/metadata changes; code and data bytes are copied verbatim (verified byte-identical for all 3 segments).
Follows the rules of the SDK's own `.so` loader (`crt/rtld_so.c`): `ET_DYN`, `phdr[0]` = first `PT_LOAD`, `DT_GNU_HASH`
(used to size `.dynsym`), relocations in `SHT_RELA` sections, `DT_NEEDED` with `.sprx` suffix, imports bound by name.
SCE-only program headers and `DT_INIT/DT_FINI` (thunks to `module_start/stop`) are dropped on purpose so nothing starts the
module twice. `PT_SCE_RELRO` becomes a read-only `PT_LOAD`.

## Status

| Item | Status |
|---|---|
| SELF → ELF extraction | done, structure checked with `readelf` |
| `.so` satisfies the SDK loader's rules | checked by `tools/verify_so.py` (host dry run, 28 checks, 0 failures) |
| `payload/` compiles with ps5-payload-sdk | done, embedded blob verified bit-exact in `dist/r6smenu.elf` |
| **Run on a PS5** | **NOT tested** (no console here) |
| Game/offset data inside the module | **not analysed**: strings are obfuscated; no game offsets were extracted or verified |

## Limits you must know before sending it

1. **Process.** `ps5-payload-elfldr` (`elfldr_spawn`) starts the payload in a **new process** (`rfork` + `execve` of
   `SceSpZeroConf`), not inside the game. The module uses only in-process APIs (`mprotect`, `VirtualQuery`, `GetModuleList/Info`,
   no ptrace/mdbg), so in that process it can only act on itself. To affect the game the ELF has to run inside the game
   process (a loader that hijacks/runs in a live process; build with `make -C payload EXTRA_CFLAGS=-DR6S_RETURN_AFTER_START`),
   or the module needs cross-process access added (requires understanding its patch logic).
2. **Build dependence.** If the module embeds build-specific addresses for the game it was written against, they will not
   carry over to a different game build/platform. None were identified; supply the target eboot dump to determine that.
3. `R6S_SO_PATH` defaults to `/data/r6smenu.so` (the SDK's `dlopen` reads from a path). Whether that path is writable from
   your loader's process is unverified.

## Dumper (`dumper/`, `dist/r6s_dump.elf`)

Payload that dumps the main module of the running game from memory (decrypted there) to `/data/r6s_dump/`. Current version: v5 (shown in its first notification).
Defaults: title `PPSA01396`, cap 1 GiB (`make -C dumper EXTRA_CFLAGS='-DDUMP_TITLE_ID=\"...\"'`).
Start the game, send `dist/r6s_dump.elf` to the loader, then copy the folder out: `main_module.bin`, `vmmap.txt`,
`meta.txt` (pid, runtime base VA, size, unreadable pages), `param.json` (raw, for the game version).

Status: compiles; **not run on a console**. Unverified assumptions, all from SDK sources only:
- module handle `0` = main module (`elfldr.c` uses it as eboot), `mdbg_copyout` returns non-zero on failure,
  `kern.proc.vmmap` works on your firmware. If the VM map or base lookup fails the tool stops instead of guessing a size.
- Image size = VM-map entries contiguous from the base with the same path as the first one; check `vmmap.txt` before trusting it.
- The `param.json` paths are candidates, not verified.

### v5 changes (from a user-supplied log of another tool, firmware 0x14420001, PPSA01396 running)
- Title id: that log shows `01396` (the `PPSA` prefix is missing at the SDK-sample struct offset) -> v5 matches the id anywhere in the app-info buffer, full or without prefix, and logs the raw bytes.
- Confirmed by the log: `kernel_dynlib_handle(pid,"eboot.bin")`=0; `mapbase` = start of the first vmmap entry
  (`0x58c3c000`, that run only; runtime VA); image = 7 contiguous entries to `0x658b8000` (size `0xCC7C000`).
- Text entry is execute-only (`prot=0x4`), a plain read gave zeros with rc=0 -> v5 temporarily adds PROT_READ with
  `kernel_mprotect`, reads, then restores the original protection. `meta.txt` reports zero-page counts per region:
  an all-zero text region means the read did not work.
- All vmmap paths were empty, so contiguity (start == previous end) defines the image.

## SDK version matters (found 2026-01-01)

Payloads built with the ps5-payload-sdk **release zip dated Nov 19** never reached `main()` on
firmware 0x14420001 (no output, no files, only the loader's own "started" toast). The SDK's `crt1.o`
runs `__kernel_init()` before `main()` and exits silently if it fails. In that build `__kernel_init`
is 0xb68 bytes; in the two payloads that do run on the same console (`r6s_find_target.elf`,
`ztnqmenu`) it is 0xef6 bytes. Rebuilding `crt/` from the SDK git source (commit `ca939c8`,
Dec 27) and linking against it gives 0xef6. The working hypothesis is that the older crt fails on 14.42;
this is NOT yet confirmed on the console.

Rebuild recipe: copy the SDK release, run `make -C crt DESTDIR=<copy> install` from the SDK
source checkout, then build with `PS5_PAYLOAD_SDK=<copy>`.
