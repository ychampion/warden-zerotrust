# Warden broker container (follows docs/broker-contract.md section 8 of the Sentinel Sandbox).
#   docker build -t warden .            (identical: docker build -f Dockerfile.broker -t warden .)
#   docker run --rm -p 8200:8200 \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
#     -v <audit dir>:/audit warden
# CPU only, no network access needed at run time: everything (code, policy, dependencies) is baked in.
# Audit log: /audit/audit.jsonl (+ audit.jsonl.head). Signing key: /var/lib/warden (outside the audit volume).
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY sandbox/pyproject.toml sandbox/uv.lock sandbox/README.md sandbox/LICENSE sandbox/NOTICE ./sandbox/
COPY sandbox/src ./sandbox/src
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY warden ./warden
COPY policies ./policies
RUN uv sync --frozen --no-dev && mkdir -p /audit /var/lib/warden && chmod 700 /var/lib/warden

ENV SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    WARDEN_POLICY=/app/policies/policy.yaml \
    WARDEN_AUDIT_LOG=/audit/audit.jsonl \
    WARDEN_AUDIT_KEY=/var/lib/warden/audit_ed25519.key
VOLUME ["/audit"]
EXPOSE 8200
CMD ["sh", "-c", "exec uv run --no-sync sentinel broker --module warden.broker"]
