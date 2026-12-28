FROM python:3.12-slim

ARG LOCAL_UID=1000

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    wget \
    file \
    binutils \
    xxd \
    unzip \
    jq \
    ca-certificates \
    openssl \
    gdb \
    strace \
    ltrace \
    patchelf \
    netcat-openbsd \
    socat \
    dnsutils \
    libimage-exiftool-perl \
    foremost \
    sleuthkit \
    pngcheck \
    zbar-tools \
    && rm -rf /var/lib/apt/lists/*

COPY docker/worker/requirements.txt /tmp/requirements.txt

RUN pip install --no-cache-dir -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt

RUN useradd --create-home --uid ${LOCAL_UID} ctf

WORKDIR /workspace

USER ctf

CMD ["sleep", "infinity"]
