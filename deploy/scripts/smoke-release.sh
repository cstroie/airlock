#!/bin/sh
# Installs a release the way INSTALL § 2.2 and § 3 do, in throw-away virtual environments,
# and checks that it runs: migrations from the installed package, the three portal
# applications answer /healthz, preflight runs, and the bridge CLI starts. SQLite only.
#
#   deploy/scripts/smoke-release.sh [release-dir]   (default: dist/release)
set -eu
rel=$(cd "${1:-dist/release}" && pwd)
scripts=$(cd "$(dirname "$0")" && pwd)
python=${PYTHON:-python3.13}
work=$(mktemp -d)
trap 'kill $(cat "$work"/*.pid 2>/dev/null) 2>/dev/null || true; rm -rf "$work"' EXIT
cd "$work"

(cd "$rel" && sha256sum --check --quiet SHA256SUMS)
wheel=$(ls "$rel"/airlock-*.whl)

# Portal host: portal extra only (no DICOM libraries in the DMZ).
"$python" -m venv portal
portal/bin/pip install --quiet --require-hashes -r "$rel/requirements-portal.txt"
portal/bin/pip install --quiet --no-deps "$wheel"
portal/bin/python -c "import importlib.util as u; assert u.find_spec('pydicom') is None"

export AIRLOCK_ENV=dev AIRLOCK_DATABASE_URL="sqlite:///$work/portal.sqlite" \
    AIRLOCK_FILES_DIR="$work/files" AIRLOCK_SERVE_STATIC=true AIRLOCK_COOKIE_SECURE=false
mkdir -m 2770 files
key() { "$python" -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"; }
AIRLOCK_DATA_KEY=$(key) AIRLOCK_TICKET_KEY=$(key) AIRLOCK_UPLOAD_KEY=$(key)
AIRLOCK_BRIDGE_HMAC_KEYS="{\"k1\":\"$(key)\"}"
export AIRLOCK_DATA_KEY AIRLOCK_TICKET_KEY AIRLOCK_UPLOAD_KEY AIRLOCK_BRIDGE_HMAC_KEYS
portal/bin/alembic -c "$rel/alembic.ini" upgrade head

port=18080
for vhost in public staff bridgeapi; do
    portal/bin/uvicorn --factory "airlock.portal.app:${vhost}_app" --port $port \
        --log-level warning >"$vhost.log" 2>&1 &
    echo $! >"$vhost.pid"
    ok=
    for _ in $(seq 50); do
        if "$python" -c "import urllib.request as r; r.urlopen('http://127.0.0.1:$port/healthz', timeout=1)" 2>/dev/null; then
            ok=1
            break
        fi
        sleep 0.2
    done
    [ -n "$ok" ] || { cat "$vhost.log"; echo "$vhost did not answer"; exit 1; }
    echo "$vhost: /healthz ok"
    port=$((port + 1))
done
"$python" -c "import urllib.request as r; assert b'</html>' in r.urlopen('http://127.0.0.1:18080/login').read()"
echo "public: /login renders (templates, catalogs and static files are in the wheel)"
portal/bin/python "$scripts/load-test.py" http://127.0.0.1:18080 --workers 4 --seconds 3 --max-errors 0

# Preflight runs against the installed package (dev settings: warnings, no schema failure).
portal/bin/airlock-admin preflight --role staff | tee preflight.txt || true
grep -q "OK   database at revision" preflight.txt
portal/bin/airlock-admin audit-verify
portal/bin/python -m airlock.staging roster --count 2 >roster.csv  # staging aids, no DICOM needed
[ "$(wc -l <roster.csv)" -gt 2 ]

# Bridge host: bridge extra.
"$python" -m venv bridge
bridge/bin/pip install --quiet --require-hashes -r "$rel/requirements-bridge.txt"
bridge/bin/pip install --quiet --no-deps "$wheel"
bridge/bin/airlock-bridge --help >/dev/null
bridge/bin/python -c "import airlock.bridge.worker, pynetdicom, pydicom"
echo "bridge: installed and starts"
echo "release smoke test passed"
