# ps3pupextractor

A self-contained **PS3 firmware update (PUP) unpacker** for **Windows and Linux** (and
macOS), with a GUI.

It reproduces the full `pupexplode` pipeline from fail0verflow's *ps3tools* natively (no
external tools, no key files) — split the `SCEUF` container, verify HMACs, decrypt every
inner SCE package, split `CORE_OS_PACKAGE`, and decrypt every SELF/SPRX to ELF — all from a
single executable.

## Features

- **Full explode**: `PUP → sections → untar update_files.tar → unpkg each package →
  cosunpkg CORE_OS_PACKAGE → SELF/SPRX/ldr/lv0 → ELF`.
- **Self-contained**: SCE decryption (AES-128-CBC/CTR), zlib, tar and the firmware key
  database are all built in. No `~/.ps3` key files, no OpenSSL.
- **HMAC verification** of the PUP header and every section (embedded `pup-hmac` key).
- **Optional `dev_flash`** extraction (checkbox — it's large).
- **Batch mode**: point it at a folder and it processes every `*.pup` into its own output
  folder.
- **Cross-platform**: one [Avalonia](https://avaloniaui.net/) GUI that runs on Windows,
  Linux and macOS on **.NET 10**.

## Usage

Run `ps3pupextractor` (or `ps3pupextractor.exe` on Windows):

1. Browse to (or drag-drop) a `PS3UPDAT.PUP`.
2. Pick an output folder (auto-filled as `<name>_extracted`).
3. Tick **Full explode** to decrypt everything to ELF (leave it off for a plain container
   split). **Include dev_flash** is optional.
4. **Extract**, or use **Batch…** to process a whole folder of PUPs.

A command-line container-splitter is also included under `cli/` (`ps3pupextractor.c`, builds
with any C compiler — `make -C cli`, or `x86_64-w64-mingw32-gcc` for a Windows `.exe`).

## Build

Requires the **.NET 10 SDK**.

| Platform    | Command                        | Output                              |
|-------------|--------------------------------|-------------------------------------|
| Linux/macOS | `./build.sh [linux-x64]`       | `publish/<rid>/ps3pupextractor`     |
| Windows     | `build.cmd [win-x64]`          | `publish\<rid>\ps3pupextractor.exe` |

Both produce a self-contained single file (no .NET install needed to run). Or just
`dotnet run` for a quick launch. The native CLI builds with `make -C cli`. GitHub Actions
builds Windows + Linux releases on every `v*` tag (see `.github/workflows/release.yml`).

## Credits & license

The PUP/SCE format logic and the firmware key database are ported from:

- **fail0verflow / Sven Peter — ps3tools** (`pupunpack.c`, `puppack.c`, `tools.c`,
  `unself.c`, `unpkg.c`, `cosunpkg.c`, `pupexplode`), GPL-2.0.
- Public PS3 key sets (`pup-hmac`, loader/`pkg` keys) from the *ps3keys* / *scetool* key
  collections.

Accordingly this project is licensed under the **GNU GPL v2** — see [LICENSE](LICENSE).
This is reverse-engineering / homebrew tooling for firmware you own; all keys used are
already public. No warranty.
