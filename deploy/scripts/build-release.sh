#!/bin/sh
# Release build (SECURITY § 10, INSTALL § 2.2): the wheel, the pinned and hashed
# dependencies of each role from uv.lock, alembic.ini, and SHA256SUMS over all of them.
#
#   deploy/scripts/build-release.sh [out-dir]      (default: dist/release)
set -eu
out=${1:-dist/release}
rm -rf "$out"
mkdir -p "$out"
uv build --wheel --out-dir "$out"
for role in portal bridge; do
    uv export --frozen --no-dev --extra "$role" --no-emit-project --format requirements-txt \
        --output-file "$out/requirements-$role.txt" >/dev/null
done
cp alembic.ini "$out/"
git rev-parse HEAD >"$out/COMMIT" 2>/dev/null || echo unknown >"$out/COMMIT"
(cd "$out" && sha256sum -- * >SHA256SUMS)
cat "$out/SHA256SUMS"
