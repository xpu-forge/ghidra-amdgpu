# Dockerfile - self-contained build and test environment for ghidra-amdgpu
#
# Build:   docker build -t ghidra-amdgpu .
# Run:     docker run --rm ghidra-amdgpu
# Shell:   docker run --rm -it ghidra-amdgpu bash

FROM ubuntu:24.04

LABEL maintainer="ghidra-amdgpu"
LABEL description="Build and test environment for the Ghidra AMD GPU processor module"

ENV DEBIAN_FRONTEND=noninteractive

# System dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
        openjdk-21-jdk-headless \
        gradle \
        curl \
        unzip \
        jq \
        ca-certificates \
        python3 \
        python3-pip \
    && rm -rf /var/lib/apt/lists/*

ENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64

# Download and install the latest Ghidra release
RUN set -eux; \
    GHIDRA_URL=$(curl -s https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest \
        | jq -r '.assets[] | select(.name | endswith(".zip")) | .browser_download_url' \
        | head -1); \
    echo "Downloading Ghidra from: ${GHIDRA_URL}"; \
    curl -sL "${GHIDRA_URL}" -o /tmp/ghidra.zip; \
    unzip -q /tmp/ghidra.zip -d /tmp/ghidra_unpack; \
    mv /tmp/ghidra_unpack/ghidra_* /opt/ghidra; \
    rm -rf /tmp/ghidra.zip /tmp/ghidra_unpack

ENV GHIDRA_INSTALL_DIR=/opt/ghidra

# Copy project source and build
WORKDIR /build/ghidra-amdgpu
COPY . .

# Compile Sleigh definitions
RUN /opt/ghidra/support/sleigh -a data/languages

# Build the Ghidra extension
RUN gradle buildExtension

# Install the extension into Ghidra
RUN EXTENSION_ZIP=$(ls dist/*.zip | head -1) && \
    unzip -q -o "$EXTENSION_ZIP" -d /opt/ghidra/Ghidra/Extensions/

CMD ["bash", "-c", "echo 'ghidra-amdgpu build complete. Extension installed at /opt/ghidra/Ghidra/Extensions/'"]
