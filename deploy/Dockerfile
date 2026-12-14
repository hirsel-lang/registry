FROM cloudflare/cloudflared:2026.11.2@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6 AS tunnel
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates e2fsprogs mount python3 && rm -rf /var/lib/apt/lists/*
COPY toolchain/ /opt/hirsel/
COPY writer discovery discovery_cli prepare_directory snapshot_length registry_front /opt/registry/
COPY config/ /etc/hirsel/registry/
RUN chmod 0644 /etc/hirsel/registry/*.json
COPY assets/ /opt/registry/assets/
RUN chmod -R a+rX /opt/registry/assets
COPY front_config/ /etc/hirsel/registry-front/
RUN chmod 0755 /etc/hirsel/registry-front && chmod 0644 /etc/hirsel/registry-front/*.json
COPY --from=tunnel /usr/local/bin/cloudflared /usr/local/bin/cloudflared
COPY start.py projection_volume.py /opt/registry/
# The writer runs /opt/hirsel's compiler worker only on a publish; refuse a toolchain or service
# binary this image's glibc cannot load before the image ships.
COPY glibc_gate.py /tmp/glibc_gate.py
RUN python3 -I /tmp/glibc_gate.py /opt/hirsel /opt/registry && rm /tmp/glibc_gate.py
# Fly replaces CMD with the release command.
CMD ["python3", "-u", "/opt/registry/start.py"]
