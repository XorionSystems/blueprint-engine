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

# ---- native-builder: static C++23 bp-native with embedded SQLite 3.55.0 (FTS5) ----
# SQLite floor (>= 3.51.3, != 3.52.0) is enforced by the pinned SHA-256 of the official amalgamation zip AND at
# runtime by bp-native itself (check_sqlite_version_floor).
# sqlite.org published sha3-256 for the zip: d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214
FROM oven/bun:1-debian@sha256:5093ee12bc622d7a9bff71ead39a6f248e68d4161646ed6a208daa9464464709 AS native-builder

ARG SQLITE_AMALGAMATION_URL=https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip
ARG SQLITE_AMALGAMATION_SHA256=c3408626159420e3096ff78825648787eb92e3e1250ecbae1ea096cfeb1fd782

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      ca-certificates \
      cmake \
      curl \
      unzip \
    && apt-get clean && find /var/lib/apt/lists -type f -delete \
    && g++ --version | head -1 \
    && curl -fsSL -o /tmp/sqlite.zip "${SQLITE_AMALGAMATION_URL}" \
    && echo "${SQLITE_AMALGAMATION_SHA256}  /tmp/sqlite.zip" | sha256sum -c - \
    && mkdir -p /opt/sqlite && unzip -q -j /tmp/sqlite.zip -d /opt/sqlite \
    && grep -q '#define SQLITE_VERSION        "3.55.0"' /opt/sqlite/sqlite3.h

WORKDIR /src/native
COPY native/CMakeLists.txt ./CMakeLists.txt
COPY native/include ./include
COPY native/src ./src
COPY native/tests ./tests
# self-test locates tests/fixtures/profile.v1.golden.json by walking up from the cwd (/src/native -> /src)
COPY tests/fixtures/profile.v1.golden.json /src/tests/fixtures/profile.v1.golden.json
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DSQLITE_AMALGAMATION=/opt/sqlite/sqlite3.c \
      -DCMAKE_EXE_LINKER_FLAGS="-static-libstdc++ -static-libgcc" \
    && cmake --build build -j"$(nproc)" \
    && install -m 0755 build/bp-native /usr/local/bin/bp-native \
    && strip /usr/local/bin/bp-native \
    && /usr/local/bin/bp-native --version \
    && /usr/local/bin/bp-native --version | grep -q '"sqlite_version":"3.55.0"' \
    && /usr/local/bin/bp-native self-test \
    && /usr/local/bin/bp-native retriever-test \
    && /usr/local/bin/bp-native mcp-test \
    && ldd /usr/local/bin/bp-native \
    && ! ldd /usr/local/bin/bp-native | grep -Ei 'libsqlite3|not found'

FROM oven/bun:1-debian@sha256:5093ee12bc622d7a9bff71ead39a6f248e68d4161646ed6a208daa9464464709 AS runtime
WORKDIR /app

COPY --from=git-builder /usr/local/bin/git* /usr/local/bin/
COPY --from=git-builder /usr/local/libexec/git-core /usr/local/libexec/git-core
COPY --from=git-builder /usr/local/share/git-core /usr/local/share/git-core
COPY --from=native-builder /usr/local/bin/bp-native /usr/local/bin/bp-native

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
COPY --chown=bpforge:bpforge migrations ./migrations
COPY --chown=bpforge:bpforge schemas ./schemas
COPY --chown=bpforge:bpforge bin ./bin
# bp-native self-test locates its golden profile fixture by walking up from the cwd (/app)
COPY --chown=bpforge:bpforge tests/fixtures/profile.v1.golden.json ./tests/fixtures/profile.v1.golden.json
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
