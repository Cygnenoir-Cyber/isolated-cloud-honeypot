#!/bin/bash
# Runs once, as root, from the instance user data after the release bundle
# has been fetched from S3 and its SHA-256 checked. Installs the vendored
# wheels, fetches the operator credential, makes a self-signed certificate,
# writes the config and starts the service. Nothing here reaches anything
# but S3 (through the VPC endpoint) and the instance metadata service.
set -euo pipefail

: "${REGION:?}" "${ACCOUNT_ID:?}" "${BUCKET:?}" "${CRED_KEY:?}"
: "${APP_TARGET:?}" "${APP_ENV:?}" "${LOG_DESTINATION:?}"

# Everything a visitor sees is generated from this seed. It is made here, so
# no two installs look alike. Older stacks still pass the old fixed name.
PERSONA_SEED=$(openssl rand -hex 16)
SITE_NAME="${SITE_NAME:-}"
if [ "$SITE_NAME" = "Acme Data Exchange" ]; then SITE_NAME=""; fi
export PERSONA_SEED SITE_NAME

# Only the honeypot listens on this host. The image starts an SSH server, and
# the name resolver answers local-link queries; nobody uses either here.
for unit in sshd.service sshd.socket; do
  systemctl mask --now "$unit" 2>/dev/null || true
done
install -d -m 0755 /etc/systemd/resolved.conf.d
printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > /etc/systemd/resolved.conf.d/90-honeypot.conf
systemctl try-restart systemd-resolved.service 2>/dev/null || true

APP=/opt/honeypot
DATA=/var/lib/honeypot
ETC=/etc/honeypot

id honeypot >/dev/null 2>&1 || useradd --system --home-dir "$DATA" --no-create-home --shell /sbin/nologin honeypot
install -d -m 0750 -o honeypot -g honeypot "$DATA"
install -d -m 0755 -o root -g root "$ETC"
install -d -m 0750 -o root -g honeypot "$ETC/tls"

# Vendored wheels for this CPU, unpacked onto the import path (no pip).
arch=$(uname -m)
rm -rf "$APP/vendor"
mkdir -p "$APP/vendor"
for w in "$APP/wheels/$arch"/*.whl; do
  python3 -m zipfile -e "$w" "$APP/vendor"
done
PYTHONPATH="$APP/vendor:$APP" python3 -c 'from argon2 import PasswordHasher; PasswordHasher().hash("selftest")'
chown -R root:root "$APP"
chmod -R go-w "$APP"

# Operator credential: username and argon2id hash, readable by the service only.
aws s3api get-object --region "$REGION" --bucket "$BUCKET" --key "$CRED_KEY" "$DATA/credential.json" >/dev/null
chown honeypot:honeypot "$DATA/credential.json"
chmod 0400 "$DATA/credential.json"

# Offline location databases (DB-IP Lite), when the stack names them.
GEO_CITY_DB="" GEO_ASN_DB=""
if [ -n "${GEO_CITY_KEY:-}" ] && [ -n "${GEO_ASN_KEY:-}" ]; then
  install -d -m 0750 -o root -g honeypot "$DATA/geo"
  GEO_CITY_DB="$DATA/geo/$(basename "$GEO_CITY_KEY")"
  GEO_ASN_DB="$DATA/geo/$(basename "$GEO_ASN_KEY")"
  aws s3api get-object --region "$REGION" --bucket "$BUCKET" --key "$GEO_CITY_KEY" "$GEO_CITY_DB" >/dev/null
  aws s3api get-object --region "$REGION" --bucket "$BUCKET" --key "$GEO_ASN_KEY" "$GEO_ASN_DB" >/dev/null
  chown root:honeypot "$GEO_CITY_DB" "$GEO_ASN_DB"
  chmod 0440 "$GEO_CITY_DB" "$GEO_ASN_DB"
fi
export GEO_CITY_DB GEO_ASN_DB

# A generic name and a random lifetime: the host name would give away the
# private address, and a fixed lifetime would mark every install.
CERT_NAME=$(PYTHONPATH="$APP" python3 -m honeypot.persona --cert-name "$PERSONA_SEED")
CERT_DAYS=$((365 + RANDOM % 3000))
# Self-signed P-256 certificate, made on this instance and never stored elsewhere.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days "$CERT_DAYS" \
  -subj "/CN=$CERT_NAME" -keyout "$ETC/tls/key.pem" -out "$ETC/tls/cert.pem" 2>/dev/null
chown root:honeypot "$ETC/tls/key.pem" "$ETC/tls/cert.pem"
chmod 0440 "$ETC/tls/key.pem" "$ETC/tls/cert.pem"

TOKEN=$(curl -sf -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')
INSTANCE_ID=$(curl -sf -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/instance-id)
export INSTANCE_ID

python3 - "$ETC/config.json" <<'PY'
import json, os, sys
env = os.environ
cfg = {
    "site_name": env["SITE_NAME"],
    "target": env["APP_TARGET"],
    "env": env["APP_ENV"],
    "account_id": env["ACCOUNT_ID"],
    "region": env["REGION"],
    "instance_id": env["INSTANCE_ID"],
    "bind": "0.0.0.0",
    "http_port": 80,
    "https_port": 443,
    "tls_cert": "/etc/honeypot/tls/cert.pem",
    "tls_key": "/etc/honeypot/tls/key.pem",
    "db_path": "/var/lib/honeypot/captures.db",
    "credential_path": "/var/lib/honeypot/credential.json",
    "persona_seed": env["PERSONA_SEED"],
    "mask_key_path": "/var/lib/honeypot/mask.key",
    "sensor_id": env.get("SENSOR_ID", ""),
    "release_sha256": env.get("RELEASE_SHA256", ""),
    "selftest_enabled": True,
    "log_destination": env["LOG_DESTINATION"],
    "regional_bucket": env["BUCKET"],
    "central_account_id": env.get("CENTRAL_ACCOUNT_ID", ""),
    "central_region": env.get("CENTRAL_REGION", ""),
    "sink": "s3",
    "geo_city_db": env.get("GEO_CITY_DB", ""),
    "geo_asn_db": env.get("GEO_ASN_DB", ""),
    "intel_enabled": env.get("INTEL_ENABLED", "false") == "true",
}
with open(sys.argv[1], "w") as fh:
    json.dump(cfg, fh, indent=2)
PY
# The seed gives away every planted secret: not for other users of the host.
chown root:honeypot "$ETC/config.json"
chmod 0640 "$ETC/config.json"
PYTHONPATH="$APP/vendor:$APP" python3 -c 'import sys; from honeypot.config import Config; Config.load(sys.argv[1])' "$ETC/config.json"

install -m 0644 "$APP/deploy/honeypot.service" /etc/systemd/system/honeypot.service
systemctl daemon-reload
systemctl enable --now honeypot.service
echo "honeypot installed: $(date -u +%FT%TZ)"
