FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates e2fsprogs mount nginx-core python3 && rm -rf /var/lib/apt/lists/*
COPY toolchain/ /opt/hirsel/
COPY writer discovery discovery_cli /opt/registry/
COPY --chown=11002:11002 prepared/ /opt/registry/prepared/
COPY config/ /etc/hirsel/registry/
RUN chmod 0644 /etc/hirsel/registry/*.json
COPY assets/ /opt/registry/assets/
RUN chmod -R a+rX /opt/registry/assets
COPY nginx.conf /etc/nginx/nginx.conf
COPY start.py projection_volume.py /opt/registry/
ENTRYPOINT ["python3", "-u", "/opt/registry/start.py"]
