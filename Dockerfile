FROM python:3.12-slim

ARG LOCAL_UID=1000

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    file \
    binutils \
    xxd \
    unzip \
    jq \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --uid ${LOCAL_UID} ctf

WORKDIR /workspace

USER ctf

CMD ["sleep", "infinity"]
