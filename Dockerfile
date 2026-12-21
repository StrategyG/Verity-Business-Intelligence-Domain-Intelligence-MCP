# Verity MCP — artefak deploy (lisensi proprietary, lihat LICENSE).
# Satu image, pilar dipilih via VERITY_PILLAR (marketplace|finance|inventory|rest).
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app/src \
    VERITY_PILLAR=marketplace \
    VERITY_MCP_PORT=8000 \
    VERITY_DATA_DIR=/data

WORKDIR /app

# Layout sumber dipertahankan (/app/src + /app/configs): path config bawaan
# dihitung relatif terhadap file sumber, jadi install editable disengaja.
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY configs ./configs
COPY alembic ./alembic
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN pip install --no-cache-dir -e . \
    && chmod +x /usr/local/bin/docker-entrypoint.sh \
    && groupadd --gid 10001 verity \
    && useradd --uid 10001 --gid verity --home-dir /app --no-create-home verity \
    && mkdir -p /data \
    && chown -R verity:verity /app /data

USER verity
VOLUME ["/data"]

# Satu pilar per container: 8000 Marketplace, 8010 Finance, 8020 Inventory,
# 8030 Gateway, 8040 Compliance, 8050 Lead Risk, 8060 Marketing, 8070 Swarm,
# 8080 Dot-OS + Reverse-MCP.
EXPOSE 8000 8010 8020 8030 8040 8050 8060 8070 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('VERITY_MCP_PORT','8000'), timeout=4)" || exit 1

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
