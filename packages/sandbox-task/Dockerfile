FROM node:24-bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    bubblewrap \
    git \
    curl \
    ca-certificates \
    procps \
    iptables \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
