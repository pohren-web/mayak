# The tool chain of the CI job `chr` in one Linux image, for running that job
# on a developer machine with Docker (scripts/chr/docker-chr.mjs): Go, Node,
# QEMU and the helpers ci-chr.sh needs. No project files are baked in.
FROM node:24-bookworm-slim AS node

FROM golang:1.27.5-bookworm
RUN apt-get update -q \
 && apt-get install -y -q --no-install-recommends qemu-system-x86 jq curl unzip openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && git config --global --add safe.directory /src
