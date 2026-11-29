#!/bin/sh
# Render the NAXSI site template, substituting ONLY our knob so naxsi's $SQL/$XSS stay literal.
set -eu
: "${NAXSI_THRESHOLD:=8}"
export NAXSI_THRESHOLD
mkdir -p /etc/nginx/conf.d
envsubst '${NAXSI_THRESHOLD}' < /etc/nginx/templates/default.conf.template > /etc/nginx/conf.d/default.conf
nginx -t
exec nginx -g 'daemon off;'
