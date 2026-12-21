# Static site. Not deployed by this repository.
# Railway sets PORT. The process listens on that port.
FROM nginx:1.27-alpine
COPY nginx.conf.template /etc/nginx/nginx.conf.template
COPY docker-entrypoint.sh /docker-entrypoint.sh
COPY index.html styles.css explorer.js version.json logo.png favicon.png favicon.ico apple-touch-icon.png og.png /usr/share/nginx/html/
# Stamp content hashes so a new index.html cannot load a cached styles.css or
# explorer.js. Query strings keep the real filenames, so serving apps/site/
# locally still works with the source index.html.
RUN chmod +x /docker-entrypoint.sh \
 && css_hash="$(sha256sum /usr/share/nginx/html/styles.css | cut -c1-8)" \
 && js_hash="$(sha256sum /usr/share/nginx/html/explorer.js | cut -c1-8)" \
 && logo_hash="$(sha256sum /usr/share/nginx/html/logo.png | cut -c1-8)" \
 && sed -i "s|styles.css?v=[^\"]*|styles.css?v=${css_hash}|" /usr/share/nginx/html/index.html \
 && sed -i "s|explorer.js?v=[^\"]*|explorer.js?v=${js_hash}|" /usr/share/nginx/html/index.html \
 && sed -i "s|logo.png?v=[^\"]*|logo.png?v=${logo_hash}|" /usr/share/nginx/html/index.html \
 && grep -F "href=\"styles.css?v=${css_hash}\"" /usr/share/nginx/html/index.html \
 && grep -F "src=\"explorer.js?v=${js_hash}\"" /usr/share/nginx/html/index.html \
 && grep -F "src=\"logo.png?v=${logo_hash}\"" /usr/share/nginx/html/index.html
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/docker-entrypoint.sh"]
