#!/usr/bin/env bash
# WAIS PoD — Production Deploy Script
# Target: Ubuntu 24.04 (Hetzner CX22 or similar)
# Usage:  ssh root@your-server 'bash -s' < deploy/setup.sh
#    or:  scp -r . root@your-server:/tmp/wais-deploy && ssh root@your-server 'bash /tmp/wais-deploy/deploy/setup.sh'

set -euo pipefail

REPO_URL="https://github.com/deeger-dev/proof-of-delegation.git"
INSTALL_DIR="/opt/wais"
WAIS_USER="wais"

# ---------- Colors ----------
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

# ---------- Pre-checks ----------
[[ $EUID -eq 0 ]] || error "This script must be run as root."
[[ -f /etc/os-release ]] && source /etc/os-release
[[ "${ID:-}" == "ubuntu" ]] || warn "This script is designed for Ubuntu. Proceed with caution."

info "Starting WAIS PoD production deployment..."

# ---------- 1. System packages ----------
info "Installing system packages..."
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip nginx certbot python3-certbot-nginx git ufw > /dev/null

# ---------- 2. Firewall ----------
info "Configuring firewall..."
ufw allow OpenSSH > /dev/null 2>&1 || true
ufw allow 'Nginx Full' > /dev/null 2>&1 || true
ufw --force enable > /dev/null 2>&1 || true

# ---------- 3. System user ----------
if ! id "$WAIS_USER" &>/dev/null; then
    info "Creating system user '$WAIS_USER'..."
    useradd --system --no-create-home --shell /usr/sbin/nologin "$WAIS_USER"
else
    info "User '$WAIS_USER' already exists."
fi

# ---------- 4. Clone / update repo ----------
if [[ -d "$INSTALL_DIR/.git" ]]; then
    info "Updating existing repo at $INSTALL_DIR..."
    cd "$INSTALL_DIR"
    git fetch origin
    git reset --hard origin/main
else
    info "Cloning repo to $INSTALL_DIR..."
    git clone "$REPO_URL" "$INSTALL_DIR"
    cd "$INSTALL_DIR"
fi

# ---------- 5. Python venv + install ----------
info "Setting up Python virtual environment..."
python3 -m venv "$INSTALL_DIR/.venv"
"$INSTALL_DIR/.venv/bin/pip" install --quiet --upgrade pip
"$INSTALL_DIR/.venv/bin/pip" install --quiet -e ".[platform,store]"

# ---------- 6. Environment file ----------
ENV_FILE="$INSTALL_DIR/.env.production"
if [[ ! -f "$ENV_FILE" ]]; then
    info "Creating .env.production from template (EDIT THIS!)..."
    cp "$INSTALL_DIR/deploy/.env.production.template" "$ENV_FILE"
    warn ">>> You MUST edit $ENV_FILE with real credentials before starting services. <<<"
else
    info ".env.production already exists, skipping."
fi
chown "$WAIS_USER:$WAIS_USER" "$ENV_FILE"
chmod 600 "$ENV_FILE"

# ---------- 7. Keys directory ----------
info "Ensuring keys/ directory exists..."
mkdir -p "$INSTALL_DIR/keys"
chown -R "$WAIS_USER:$WAIS_USER" "$INSTALL_DIR/keys"

# ---------- 8. Nginx configs ----------
info "Deploying nginx configurations..."
cp "$INSTALL_DIR/deploy/nginx/pod.deeger.io.conf"   /etc/nginx/sites-available/pod.deeger.io.conf
cp "$INSTALL_DIR/deploy/nginx/store.deeger.io.conf" /etc/nginx/sites-available/store.deeger.io.conf
ln -sf /etc/nginx/sites-available/pod.deeger.io.conf   /etc/nginx/sites-enabled/
ln -sf /etc/nginx/sites-available/store.deeger.io.conf /etc/nginx/sites-enabled/

# Remove default site if present
rm -f /etc/nginx/sites-enabled/default

nginx -t || error "Nginx config test failed!"
systemctl reload nginx

# ---------- 9. SSL certificates ----------
info "Requesting SSL certificates with certbot..."
info "(If this is the first run, ensure DNS A records point to this server)"
certbot --nginx \
    -d pod.deeger.io \
    -d store.deeger.io \
    --non-interactive \
    --agree-tos \
    --redirect \
    -m admin@deeger.io \
    || warn "Certbot failed — you may need to run it manually after DNS propagates."

# ---------- 10. systemd services ----------
info "Installing systemd services..."
cp "$INSTALL_DIR/deploy/wais-platform.service" /etc/systemd/system/
cp "$INSTALL_DIR/deploy/wais-store.service"    /etc/systemd/system/
systemctl daemon-reload
systemctl enable wais-platform wais-store

# ---------- 11. Start services ----------
info "Starting services..."
systemctl restart wais-platform
info "Waiting for platform to be ready..."
sleep 3
systemctl restart wais-store

# ---------- 12. Verify ----------
echo ""
echo "============================================="
info "Deployment complete!"
echo "============================================="
echo ""
echo "Verify with:"
echo "  curl https://pod.deeger.io/healthz"
echo "  curl https://store.deeger.io/healthz"
echo "  curl https://pod.deeger.io/.well-known/jwks.json"
echo "  curl https://store.deeger.io/api/products"
echo ""
echo "Service management:"
echo "  systemctl status wais-platform wais-store"
echo "  journalctl -u wais-platform -f"
echo "  journalctl -u wais-store -f"
echo ""

if grep -q "change-me" "$ENV_FILE" 2>/dev/null; then
    warn ">>> .env.production still has placeholder values! Edit $ENV_FILE and restart services. <<<"
    echo "  nano $ENV_FILE"
    echo "  systemctl restart wais-platform && sleep 3 && systemctl restart wais-store"
fi
