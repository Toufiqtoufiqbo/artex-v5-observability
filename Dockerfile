# syntax=docker/dockerfile:1
#
# Runtime image (nothing is compiled inside): it installs the common
# recon/agent tooling and receives a prebuilt Linux single binary.
# The binary is cross-compiled by CI's binaries job (pure Go, no QEMU) and
# placed in the build context at dist/<TARGETARCH>/artex, so multi-arch
# builds only emulate the apt layer.
#
# Manual local build:
#   cd web && npm run build:static && cd ..
#   cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
#   docker build -t artex:local .
FROM python:3.12-slim-bookworm
ARG TARGETARCH
# Common tools: ripgrep / curl / vim plus a standard recon kit (adjust as needed).
# Node 22 matches the version used by the release workflow. The Playwright
# toolchain is pinned: `@latest` made every rebuild a different image.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
# Pre-install Playwright MCP and CLI globally so the runtime never downloads.
# Browsers go to a shared path (not root's home) so the non-root user below
# can actually use them.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN npm install -g playwright@1.66.0 @playwright/mcp@0.0.87 @playwright/cli@0.1.26 \
    && playwright-cli --help \
    && playwright install-deps chromium \
    && playwright install chromium \
    && rm -rf /var/lib/apt/lists/*
# One unprivileged runtime user (uid 10001). /app must stay writable by it:
# jwt.key and the self-update staging area live next to the binary.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin artex \
    && mkdir -p /app/data /ms-playwright \
    && chown -R artex:artex /app /ms-playwright
WORKDIR /app
# Prebuilt binary for the target architecture (dist/amd64/artex or dist/arm64/artex)
COPY dist/${TARGETARCH}/artex /app/artex
# Supervisor start script: decides whether to relaunch by exit code; the
# in-page one-click update relies on it to complete the swap. It also forwards
# SIGTERM to artex -- docker stop only signals PID 1, and without the forward
# artex would never see it and would be SIGKILLed after 10 seconds.
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/start.sh && chown artex:artex /app/artex /app/start.sh
COPY --chown=artex:artex skills/ /app/skills/
# data/ (SQLite traffic stores, jwt.key, uploads) is the persistence point.
VOLUME ["/app/data"]
EXPOSE 8787 8788
USER artex
ENTRYPOINT ["/app/start.sh"]
# The addresses must be spelled explicitly. ":8787" is an empty host, which
# checkBindPolicy refuses *before* it consults ARTEX_ALLOW_NONLOOPBACK_BIND -
# so the container would refuse to start no matter what docker-compose.yml
# sets. 0.0.0.0 is the same effective bind and is the form the policy accepts
# under the documented opt-in.
CMD ["-addr", "0.0.0.0:8787", "-proxy", "0.0.0.0:8788"]
