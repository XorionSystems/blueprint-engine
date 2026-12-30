# blueprint-engine self-hosted query-plane & ingest runtime (non-root, multi-stage)
FROM oven/bun:1-debian@sha256:5093ee12bc622d7a9bff71ead39a6f248e68d4161646ed6a208daa9464464709 AS base
WORKDIR /app

FROM base AS runtime
RUN apt-get update \
  && apt-get install -y --no-install-recommends clang git ca-certificates postgresql-client \
  && rm -rf /var/lib/apt/lists/* \
  && git config --system safe.directory '*' \
  && groupadd --gid 10001 bpforge \
  && useradd --uid 10001 --gid 10001 --home-dir /home/bpforge --create-home --shell /usr/sbin/nologin bpforge

COPY --chown=bpforge:bpforge package.json tsconfig.json ./
COPY --chown=bpforge:bpforge packages ./packages
COPY --chown=bpforge:bpforge forge ./forge
COPY --chown=bpforge:bpforge migrations ./migrations
COPY --chown=bpforge:bpforge schemas ./schemas
COPY --chown=bpforge:bpforge bin ./bin
COPY --chown=bpforge:bpforge deploy/self-hosted/bp-server.ts ./deploy/self-hosted/bp-server.ts

USER bpforge
ENV NODE_ENV=production \
    BP_PORT=4319 \
    BP_BIND_HOST=0.0.0.0 \
    PATH="/app/bin:${PATH}"

EXPOSE 4319

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD bun -e "fetch('http://127.0.0.1:' + (process.env.BP_PORT || '4319') + '/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["bun", "run", "deploy/self-hosted/bp-server.ts"]
