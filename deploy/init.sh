#!/usr/bin/env bash
# Creates the secrets of a new deployment: .env, heimdall.env, and the files in secrets/. Run it once on the server.
set -euo pipefail
cd "$(dirname "$0")"
umask 077

for file in .env heimdall.env secrets/key-ring.pfx secrets/master.key; do
  if [ -e "$file" ]; then
    echo "$file exists. New passwords would not match the database, so nothing changed." >&2
    exit 1
  fi
done

# Hex only, so a value needs no quoting in a connection string.
secret() { openssl rand -hex 32; }
app_password=$(secret)
platform_password=$(secret)
certificate_password=$(secret)

# The certificate that encrypts the Data Protection key ring.
mkdir -p secrets
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=heimdall-key-ring" \
  -keyout "$work/key" -out "$work/crt" 2>/dev/null
PASSWORD=$certificate_password openssl pkcs12 -export -inkey "$work/key" -in "$work/crt" \
  -out secrets/key-ring.pfx -passout env:PASSWORD

# The master key that encrypts the signing keys in the database (D97).
openssl rand -base64 32 > secrets/master.key

# The server runs as uid 1654 and must read both files. The folder stays closed to other users of this machine.
chmod 644 secrets/key-ring.pfx secrets/master.key

cat > .env <<EOF
# Read by Docker Compose. Paste the token of the tunnel here.
TUNNEL_TOKEN=
POSTGRES_PASSWORD=$(secret)
OWNER_PASSWORD=$(secret)
APP_PASSWORD=$app_password
PLATFORM_PASSWORD=$platform_password
EOF

cat > heimdall.env <<EOF
# Settings of the Heimdall server. Each key is in docs/operations.md, "Configuration reference".
ConnectionStrings__Heimdall=Host=postgres;Database=heimdall;Username=heimdall_app_login;Password=$app_password
ConnectionStrings__HeimdallPlatform=Host=postgres;Database=heimdall;Username=heimdall_platform_login;Password=$platform_password
Heimdall__DataProtection__CertificatePassword=$certificate_password
Heimdall__Registration__CodeKey=$(openssl rand -base64 32)
# Sign-up and password reset send email. Fill these in to use them.
#Heimdall__Email__FromAddress=no-reply@example.com
#Heimdall__Email__Smtp__Host=smtp.example.com
#Heimdall__Email__Smtp__Username=
#Heimdall__Email__Smtp__Password=
EOF

echo "Created .env, heimdall.env, secrets/key-ring.pfx, and secrets/master.key. Next: set TUNNEL_TOKEN in .env."
