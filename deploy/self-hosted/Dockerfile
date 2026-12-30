# blueprint-engine self-hosted query-plane & ingest runtime (non-root, multi-stage)
# Enforces SHA-256-verified upstream Git >= 2.50.1 (CVE-2025-48384 / GIT-G1 floor).
FROM oven/bun:1-debian@sha256:5093ee12bc622d7a9bff71ead39a6f248e68d4161646ed6a208daa9464464709 AS git-builder

ARG GIT_VERSION=2.50.1
ARG GIT_TARBALL_SHA256=7e3e6c36decbd8f1eedd14d42db6674be03671c2204864befa2a41756c5c8fc4

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      ca-certificates \
      curl \
      libcurl4-gnutls-dev \
      libexpat1-dev \
      libssl-dev \
      xz-utils \
      zlib1g-dev \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL -o /tmp/git.tar.xz "https://mirrors.edge.kernel.org/pub/software/scm/git/git-${GIT_VERSION}.tar.xz" \
    && echo "${GIT_TARBALL_SHA256}  /tmp/git.tar.xz" | sha256sum -c - \
    && mkdir -p /tmp/git-src \
    && tar -xJf /tmp/git.tar.xz -C /tmp/git-src --strip-components=1 \
    && make -C /tmp/git-src -j"$(nproc)" prefix=/usr/local sysconfdir=/etc NO_TCLTK=1 NO_GETTEXT=1 NO_PERL=1 NO_PYTHON=1 install \
    && /usr/local/bin/git --version \
    && rm -rf /tmp/git.tar.xz /tmp/git-src

FROM oven/bun:1-debian@sha256:5093ee12bc622d7a9bff71ead39a6f248e68d4161646ed6a208daa9464464709 AS runtime
WORKDIR /app

COPY --from=git-builder /usr/local/bin/git* /usr/local/bin/
COPY --from=git-builder /usr/local/libexec/git-core /usr/local/libexec/git-core
COPY --from=git-builder /usr/local/share/git-core /usr/local/share/git-core

# Runtime libraries for upstream Git 2.50.1 + Clang + psql (never Debian apt git < 2.50.1)
RUN apt-get update \
  && apt-get install -y --no-install-recommends \
       clang \
       ca-certificates \
       libcurl3t64-gnutls \
       libexpat1 \
       postgresql-client \
       zlib1g \
  && rm -rf /var/lib/apt/lists/* \
  && git --version | grep -E '^git version (2\.50\.[1-9][0-9]*|2\.(5[1-9]|[6-9][0-9])\.|[3-9]\.)' \
  && git config --system core.hooksPath /dev/null \
  && git config --system protocol.file.allow never \
  && git config --system credential.helper "" \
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
    GIT_CONFIG_COUNT=3 \
    GIT_CONFIG_KEY_0=core.hooksPath \
    GIT_CONFIG_VALUE_0=/dev/null \
    GIT_CONFIG_KEY_1=protocol.file.allow \
    GIT_CONFIG_VALUE_1=never \
    GIT_CONFIG_KEY_2=credential.helper \
    GIT_CONFIG_VALUE_2= \
    PATH="/app/bin:${PATH}"

EXPOSE 4319

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD bun -e "fetch('http://127.0.0.1:' + (process.env.BP_PORT || '4319') + '/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["bun", "run", "deploy/self-hosted/bp-server.ts"]
