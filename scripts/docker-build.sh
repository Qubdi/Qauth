#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# docker build, with a layer cache that CI keeps between runs (OPS-029).
# Usage: scripts/docker-build.sh <docker build arguments>
# Set QAUTH_BUILD_CACHE_DIR (CI does, with actions/cache) to read and write a local buildx cache there;
# without it this is a plain quiet `docker build`.
set -euo pipefail
dir="${QAUTH_BUILD_CACHE_DIR:-}"
if [ -z "$dir" ]; then
  exec docker build -q "$@" >/dev/null
fi
docker buildx build --load -q \
  --cache-from "type=local,src=$dir" --cache-to "type=local,dest=$dir-new,mode=max" "$@" >/dev/null
# replace the cache, or it only ever grows
rm -rf "$dir" && mv "$dir-new" "$dir"
