#!/bin/sh
set -eu
PORT="${PORT:-8080}"
# 2048 worker connections need more than the common 1024 open-file default.
ulimit -n 8192 2>/dev/null || true
mkdir -p /tmp/nginx-cache
if id nginx >/dev/null 2>&1; then
  chown nginx:nginx /tmp/nginx-cache 2>/dev/null || true
fi

if [ -n "${EXPLORER_UPSTREAM:-}" ]; then
  cat > /tmp/explorer-api.snippet <<EOF
    location = /api/explorer {
      limit_req zone=api_per_ip burst=40 nodelay;
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_upstream ${EXPLORER_UPSTREAM};
      proxy_pass \$explorer_upstream;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_cache canary_explorer;
      proxy_cache_key \$scheme\$proxy_host\$uri\$is_args\$args;
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      proxy_cache_use_stale error timeout updating http_502 http_503 http_504;
      proxy_cache_background_update on;
      add_header X-Cache-Status \$upstream_cache_status;
    }

    location = /api/mempool {
      limit_req zone=api_per_ip burst=40 nodelay;
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_upstream ${EXPLORER_UPSTREAM};
      proxy_pass \$explorer_upstream;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_cache canary_explorer;
      proxy_cache_key \$scheme\$proxy_host\$uri\$is_args\$args;
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      proxy_cache_use_stale error timeout updating http_502 http_503 http_504;
      proxy_cache_background_update on;
      add_header X-Cache-Status \$upstream_cache_status;
    }

    location = /api/tx {
      limit_req zone=api_per_ip burst=40 nodelay;
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_upstream ${EXPLORER_UPSTREAM};
      proxy_pass \$explorer_upstream;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_cache canary_explorer;
      proxy_cache_key \$scheme\$proxy_host\$uri\$is_args\$args;
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      add_header X-Cache-Status \$upstream_cache_status;
    }

    location = /api/block {
      limit_req zone=api_per_ip burst=40 nodelay;
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_upstream ${EXPLORER_UPSTREAM};
      proxy_pass \$explorer_upstream;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_cache canary_explorer;
      proxy_cache_key \$scheme\$proxy_host\$uri\$is_args\$args;
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      add_header X-Cache-Status \$upstream_cache_status;
    }

    location = /api/address {
      limit_req zone=api_per_ip burst=40 nodelay;
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_upstream ${EXPLORER_UPSTREAM};
      proxy_pass \$explorer_upstream;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_cache canary_explorer;
      proxy_cache_key \$scheme\$proxy_host\$uri\$is_args\$args;
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      add_header X-Cache-Status \$upstream_cache_status;
    }

    location /api/ {
      limit_req zone=api_per_ip burst=40 nodelay;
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
      limit_req zone=api_per_ip burst=40 nodelay;
      default_type application/json;
      return 503 '{"error":"The explorer is not connected to a node."}';
    }
EOF
fi
sed "s/__PORT__/${PORT}/" /etc/nginx/nginx.conf.template > /etc/nginx/nginx.conf
exec nginx -g "daemon off;"
