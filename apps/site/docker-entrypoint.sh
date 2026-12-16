#!/bin/sh
set -eu
PORT="${PORT:-8080}"
if [ -n "${EXPLORER_UPSTREAM:-}" ]; then
  cat > /tmp/explorer-api.snippet <<EOF
    location /api/ {
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_upstream ${EXPLORER_UPSTREAM};
      proxy_pass \$explorer_upstream;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
    }
EOF
else
  cat > /tmp/explorer-api.snippet <<'EOF'
    location /api/ {
      default_type application/json;
      return 503 '{"error":"The explorer is not connected to a node."}';
    }
EOF
fi
sed "s/__PORT__/${PORT}/" /etc/nginx/nginx.conf.template > /etc/nginx/nginx.conf
exec nginx -g "daemon off;"
