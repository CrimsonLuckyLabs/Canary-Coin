#!/bin/sh
set -eu
PORT="${PORT:-8080}"
# 2048 worker connections need more than the common 1024 open-file default.
ulimit -n 8192 2>/dev/null || true
mkdir -p /tmp/nginx-cache
if id nginx >/dev/null 2>&1; then
  chown nginx:nginx /tmp/nginx-cache 2>/dev/null || true
fi

# Shared cache key so a response from either seed can satisfy the other.
# proxy_host is omitted on purpose: failover must reuse a still-fresh entry
# and, only after both seeds fail, the last good stale copy.
CACHE_KEY='$scheme$uri$is_args$args'

write_single_upstream() {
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
}

# Primary is tried first. A refused connection or 502/503/504 goes to the
# backup seed. Stale cache is used only on the backup hop, so a live seed
# is preferred over an old cached height.
write_dual_upstream() {
  cat > /tmp/explorer-api.snippet <<EOF
    location = /api/explorer {
      limit_req zone=api_per_ip burst=40 nodelay;
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_upstream ${EXPLORER_UPSTREAM};
      proxy_pass \$explorer_upstream;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_connect_timeout 3s;
      proxy_cache canary_explorer;
      proxy_cache_key ${CACHE_KEY};
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      proxy_intercept_errors on;
      error_page 502 503 504 = @explorer_backup;
      add_header X-Cache-Status \$upstream_cache_status;
      add_header X-Explorer-Peer primary;
    }

    location @explorer_backup {
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_backup ${EXPLORER_UPSTREAM_BACKUP};
      proxy_pass \$explorer_backup;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_connect_timeout 3s;
      proxy_cache canary_explorer;
      proxy_cache_key ${CACHE_KEY};
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      # Wait for a live backup response. Serve stale only if that seed also fails.
      proxy_cache_use_stale error timeout http_502 http_503 http_504;
      add_header X-Cache-Status \$upstream_cache_status;
      add_header X-Explorer-Peer backup;
    }

    location = /api/mempool {
      limit_req zone=api_per_ip burst=40 nodelay;
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_upstream ${EXPLORER_UPSTREAM};
      proxy_pass \$explorer_upstream;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_connect_timeout 3s;
      proxy_cache canary_explorer;
      proxy_cache_key ${CACHE_KEY};
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      proxy_intercept_errors on;
      error_page 502 503 504 = @mempool_backup;
      add_header X-Cache-Status \$upstream_cache_status;
      add_header X-Explorer-Peer primary;
    }

    location @mempool_backup {
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_backup ${EXPLORER_UPSTREAM_BACKUP};
      proxy_pass \$explorer_backup;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_connect_timeout 3s;
      proxy_cache canary_explorer;
      proxy_cache_key ${CACHE_KEY};
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      # Wait for a live backup response. Serve stale only if that seed also fails.
      proxy_cache_use_stale error timeout http_502 http_503 http_504;
      add_header X-Cache-Status \$upstream_cache_status;
      add_header X-Explorer-Peer backup;
    }

    location = /api/tx {
      limit_req zone=api_per_ip burst=40 nodelay;
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_upstream ${EXPLORER_UPSTREAM};
      proxy_pass \$explorer_upstream;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_connect_timeout 3s;
      proxy_cache canary_explorer;
      proxy_cache_key ${CACHE_KEY};
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      proxy_intercept_errors on;
      error_page 502 503 504 = @tx_backup;
      add_header X-Cache-Status \$upstream_cache_status;
      add_header X-Explorer-Peer primary;
    }

    location @tx_backup {
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_backup ${EXPLORER_UPSTREAM_BACKUP};
      proxy_pass \$explorer_backup;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_connect_timeout 3s;
      proxy_cache canary_explorer;
      proxy_cache_key ${CACHE_KEY};
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      add_header X-Cache-Status \$upstream_cache_status;
      add_header X-Explorer-Peer backup;
    }

    location = /api/block {
      limit_req zone=api_per_ip burst=40 nodelay;
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_upstream ${EXPLORER_UPSTREAM};
      proxy_pass \$explorer_upstream;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_connect_timeout 3s;
      proxy_cache canary_explorer;
      proxy_cache_key ${CACHE_KEY};
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      proxy_intercept_errors on;
      error_page 502 503 504 = @block_backup;
      add_header X-Cache-Status \$upstream_cache_status;
      add_header X-Explorer-Peer primary;
    }

    location @block_backup {
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_backup ${EXPLORER_UPSTREAM_BACKUP};
      proxy_pass \$explorer_backup;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_connect_timeout 3s;
      proxy_cache canary_explorer;
      proxy_cache_key ${CACHE_KEY};
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      add_header X-Cache-Status \$upstream_cache_status;
      add_header X-Explorer-Peer backup;
    }

    location = /api/address {
      limit_req zone=api_per_ip burst=40 nodelay;
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_upstream ${EXPLORER_UPSTREAM};
      proxy_pass \$explorer_upstream;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_connect_timeout 3s;
      proxy_cache canary_explorer;
      proxy_cache_key ${CACHE_KEY};
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      proxy_intercept_errors on;
      error_page 502 503 504 = @address_backup;
      add_header X-Cache-Status \$upstream_cache_status;
      add_header X-Explorer-Peer primary;
    }

    location @address_backup {
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_backup ${EXPLORER_UPSTREAM_BACKUP};
      proxy_pass \$explorer_backup;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_connect_timeout 3s;
      proxy_cache canary_explorer;
      proxy_cache_key ${CACHE_KEY};
      proxy_cache_valid 200 5s;
      proxy_cache_lock on;
      add_header X-Cache-Status \$upstream_cache_status;
      add_header X-Explorer-Peer backup;
    }

    location /api/ {
      limit_req zone=api_per_ip burst=40 nodelay;
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_upstream ${EXPLORER_UPSTREAM};
      proxy_pass \$explorer_upstream;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_connect_timeout 3s;
      proxy_intercept_errors on;
      error_page 502 503 504 = @api_backup;
      add_header X-Explorer-Peer primary;
    }

    location @api_backup {
      resolver [fd12::10] valid=10s ipv6=on;
      set \$explorer_backup ${EXPLORER_UPSTREAM_BACKUP};
      proxy_pass \$explorer_backup;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_connect_timeout 3s;
      add_header X-Explorer-Peer backup;
    }
EOF
}

if [ -n "${EXPLORER_UPSTREAM:-}" ]; then
  if [ -n "${EXPLORER_UPSTREAM_BACKUP:-}" ]; then
    write_dual_upstream
  else
    write_single_upstream
  fi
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
