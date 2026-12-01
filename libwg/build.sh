#!/bin/bash
set -euo pipefail

libwg_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [ "$#" -eq 0 ]; then
    git -C "$libwg_dir" submodule update --init -- wireguard-go
fi
wireguard_dir=${1:-"$libwg_dir/wireguard-go"}
version=$(git -C "$wireguard_dir" rev-parse HEAD)

build_dir=$(mktemp -d)
trap 'rm -rf -- "$build_dir"' EXIT
git -C "$wireguard_dir" archive "$version" | tar -x -C "$build_dir"
git -C "$build_dir" apply "$libwg_dir/wireguard-go-reconnect.patch"
printf 'package main\n\nconst Version = "%s"\n' "$version" > "$build_dir/libwg/version.go"

(
    cd "$build_dir"
    CGO_ENABLED=1 go build -trimpath -buildmode=c-archive -o libwg.a ./libwg
)
mv "$build_dir"/libwg.{a,h} "$libwg_dir/"
