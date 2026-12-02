FROM cloudflare/cloudflared:2026.11.2@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6 AS tunnel
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates e2fsprogs mount nginx-core python3 && rm -rf /var/lib/apt/lists/*
COPY toolchain/ /opt/hirsel/
COPY writer discovery discovery_cli prepare_directory snapshot_length /opt/registry/
COPY config/ /etc/hirsel/registry/
RUN mv /etc/hirsel/registry/discovery.json /etc/hirsel/registry/builtin-discovery.json \
    && chmod 0644 /etc/hirsel/registry/*.json
COPY assets/ /opt/registry/assets/
RUN chmod -R a+rX /opt/registry/assets
COPY nginx.conf /etc/nginx/nginx.conf
COPY --from=tunnel /usr/local/bin/cloudflared /usr/local/bin/cloudflared
COPY start.py projection_volume.py /opt/registry/
# Fly replaces CMD with the release command.
CMD ["python3", "-u", "/opt/registry/start.py"]
