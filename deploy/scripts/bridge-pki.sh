#!/bin/bash
# Bridge channel keys and certificates (SECURITY § 7, OPERATIONS § 8).
#
# A private CA used for nothing but the bridge channel. Run on an offline machine (or the
# internal admin workstation); the CA key never goes to either host.
#
#   bridge-pki.sh ca      DIR                  new CA (10 years)
#   bridge-pki.sh server  DIR DNS-NAME         portal certificate for the bridge vhost (1 year)
#   bridge-pki.sh client  DIR NAME             bridge client certificate (1 year)
#   bridge-pki.sh hmac                         new HMAC key (base64, 32 bytes)
#
# Output files: ca.key ca.crt, server.key server.crt, <NAME>.key <NAME>.crt, plus the
# SHA-1 fingerprint of each client certificate for AIRLOCK_BRIDGE_CLIENT_FINGERPRINTS.
set -euo pipefail
umask 077

cmd=${1:?command}
case $cmd in
  ca)
    dir=${2:?dir}; mkdir -p "$dir"
    openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
      -subj "/O=Airlock/CN=Airlock bridge CA" \
      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -keyout "$dir/ca.key" -out "$dir/ca.crt" 2>/dev/null
    echo "CA: $dir/ca.crt (keep $dir/ca.key offline)";;
  server|client)
    dir=${2:?dir}; name=${3:?name}
    [[ -r $dir/ca.key ]] || { echo "no CA in $dir" >&2; exit 1; }
    if [[ $cmd == server ]]; then
      base=server; usage=serverAuth; ext="subjectAltName=DNS:$name"
    else
      base=$name; usage=clientAuth; ext="subjectAltName=DNS:$name"
    fi
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/O=Airlock/CN=$name" \
      -keyout "$dir/$base.key" -out "$dir/$base.csr" 2>/dev/null
    openssl x509 -req -in "$dir/$base.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial \
      -days 365 -out "$dir/$base.crt" \
      -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n%s\n' "$usage" "$ext") 2>/dev/null
    rm -f "$dir/$base.csr"
    echo "$cmd certificate: $dir/$base.crt"
    if [[ $cmd == client ]]; then
      echo "fingerprint: $(openssl x509 -in "$dir/$base.crt" -noout -fingerprint -sha1 | cut -d= -f2 | tr -d : | tr A-F a-f)"
    fi;;
  hmac)
    openssl rand -base64 32;;
  *)
    echo "unknown command $cmd" >&2; exit 2;;
esac
