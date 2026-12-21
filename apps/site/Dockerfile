# Static site. Not deployed by this repository.
# Railway sets PORT. The process listens on that port.
FROM nginx:1.27-alpine
COPY nginx.conf.template /etc/nginx/nginx.conf.template
COPY docker-entrypoint.sh /docker-entrypoint.sh
COPY index.html styles.css explorer.js version.json /usr/share/nginx/html/
RUN chmod +x /docker-entrypoint.sh
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/docker-entrypoint.sh"]
