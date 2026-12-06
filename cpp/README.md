# ps3pupextractor — native C++ CLI

Dependency-light native port of the C# extraction engine (the Avalonia GUI stays
as the GUI). Byte-identical to the C# extractor on a full PS3 4.93 PUP: 1665
files, same aggregate hash, 0 mismatches.

## Build
```
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
```
Needs a C++20 compiler, OpenSSL (libcrypto), zlib, CMake >= 3.16, Python3
(build-time only, embeds ../Keys.cs). Produces `build/ps3pupextractor_cli`.

## Usage
```
ps3pupextractor_cli --explode <pup> <out> [--dev-flash]   # full pupexplode
ps3pupextractor_cli --split   <pup> <out>                 # container sections only
ps3pupextractor_cli --self    <in.self> <out.elf>         # one SELF -> ELF
```
`--explode` = split -> untar update_files.tar -> unpkg packages -> cosunpkg
CORE_OS_PACKAGE -> decrypt every SELF to .elf. `--dev-flash` also unpacks the
dev_flash_* packages.

## Note
The last SELF section's `next` field can be bogus (e.g. 0x100000000); the C#
reference truncates the source offset to int when copying, so a few header bytes
land in the ELF tail. That quirk is reproduced here to stay byte-identical.
