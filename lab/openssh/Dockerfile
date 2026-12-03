# Pinned OpenSSH portable build, used for both the lab client and the lab servers.
# Version and checksum are build arguments so that further versions can be built
# for parser fixtures. The SHA256 must match the value published in the
# OpenSSH release notes (https://www.openssh.com/releasenotes.html).

ARG BASE_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

FROM ${BASE_IMAGE} AS build
ARG OPENSSH_VERSION=10.6p2
ARG OPENSSH_SHA256=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl build-essential libssl-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSLo openssh.tar.gz \
      "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VERSION}.tar.gz" \
 && echo "${OPENSSH_SHA256}  openssh.tar.gz" | sha256sum -c - \
 && tar xzf openssh.tar.gz --strip-components=1
# No PAM: password and empty-password checks go through /etc/shadow (auth-passwd.c).
RUN ./configure --prefix=/usr/local --sysconfdir=/etc/ssh \
      --with-privsep-path=/var/empty --with-privsep-user=sshd \
 && make -j"$(nproc)" \
 && make install-nokeys DESTDIR=/out

FROM ${BASE_IMAGE}
ARG OPENSSH_VERSION=10.6p2
RUN apt-get update \
 && apt-get install -y --no-install-recommends libssl3t64 zlib1g coreutils procps python3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --home-dir /var/empty --shell /usr/sbin/nologin sshd \
 && mkdir -p /var/empty && chmod 755 /var/empty \
 && useradd --create-home --shell /bin/sh labuser \
 && usermod --password '*' labuser
COPY --from=build /out/ /
LABEL org.pqc-check.openssh-version="${OPENSSH_VERSION}"
ENV PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin

# Lab configuration and scripts (kept last so config changes rebuild quickly).
COPY scripts/ /lab/scripts/
COPY servers/ /lab/servers/
COPY profiles/ /lab/profiles/
