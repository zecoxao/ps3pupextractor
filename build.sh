#!/usr/bin/env bash
# Build the GUI (self-contained) and the native CLI on Linux/macOS.
set -e
cd "$(dirname "$0")"

RID="${1:-linux-x64}"   # e.g. linux-x64, linux-arm64, osx-x64, osx-arm64

echo "==> GUI (dotnet publish, $RID)"
dotnet publish ps3pupextractor.csproj -c Release -r "$RID" \
  --self-contained true \
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
  -o publish/"$RID"

echo "==> CLI (make)"
make -C cli

echo
echo "GUI  -> publish/$RID/ps3pupextractor"
echo "CLI  -> cli/ps3pupextractor"
