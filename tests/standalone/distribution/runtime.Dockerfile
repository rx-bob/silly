# Runtime acceptance image, intentionally without a compiler or a checkout.
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3t64 libcurl4t64 zlib1g openssl python3 procps binutils file ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /fixture && chown 65534:65534 /fixture
USER 65534:65534
WORKDIR /fixture
