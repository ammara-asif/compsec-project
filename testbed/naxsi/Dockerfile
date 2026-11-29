# NAXSI (wargio fork) using the upstream prebuilt Debian bookworm module package.
# (Compiling from source needs ~100 MB of toolchain packages; this needs a few MB.)
# The module .deb is built against bookworm's nginx (1.22.1), so nginx comes from bookworm too.
FROM debian:bookworm-slim
ARG NAXSI_VERSION=1.7

# Fetched by BuildKit (not by a container), pinned by release tag.
ADD https://github.com/wargio/naxsi/releases/download/${NAXSI_VERSION}/debian-bookworm-libnginx-mod-http-naxsi_${NAXSI_VERSION}_amd64.deb /tmp/naxsi.deb
ADD https://github.com/wargio/naxsi/releases/download/${NAXSI_VERSION}/naxsi-${NAXSI_VERSION}-src-with-deps.tar.gz /tmp/naxsi-src.tgz

RUN set -eux; \
    for i in 1 2 3 4 5; do \
      apt-get -o Acquire::Retries=5 -o Acquire::ForceIPv4=true update && \
      apt-get -o Acquire::Retries=5 -o Acquire::ForceIPv4=true install -y --no-install-recommends \
        nginx-light gettext-base /tmp/naxsi.deb && break; \
      sleep 5; \
    done; \
    test -f /usr/lib/nginx/modules/ngx_http_naxsi_module.so; \
    mkdir -p /tmp/src /etc/nginx/naxsi && tar xzf /tmp/naxsi-src.tgz -C /tmp/src; \
    cp -r /tmp/src/naxsi_rules/* /etc/nginx/naxsi/; \
    rm -rf /tmp/src /tmp/*.tgz /tmp/*.deb /var/lib/apt/lists/* /etc/nginx/sites-enabled/* /etc/nginx/modules-enabled/*; \
    ln -sf /dev/stdout /var/log/nginx/access.log; ln -sf /dev/stderr /var/log/nginx/error.log

COPY nginx.conf /etc/nginx/nginx.conf
COPY default.conf.template /etc/nginx/templates/default.conf.template
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 80
ENTRYPOINT ["/entrypoint.sh"]
