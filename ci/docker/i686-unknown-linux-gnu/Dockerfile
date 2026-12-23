FROM ubuntu:20.04
RUN apt-get update && apt-get install -y --no-install-recommends \
  gcc-multilib \
  libc6-dev \
  ca-certificates \
  && groupadd --system nonroot \
  && useradd --system --gid nonroot --create-home nonroot

USER nonroot
