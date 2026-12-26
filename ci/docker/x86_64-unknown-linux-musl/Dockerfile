FROM ubuntu:20.04
RUN apt-get update && apt-get install -y --no-install-recommends \
  gcc \
  libc6-dev \
  ca-certificates \
  musl-tools \
  && useradd --create-home --shell /bin/bash ci

# Run as an unprivileged user. ci/run-docker.sh also passes the caller's uid:gid with --user,
# so files written to the mounted target directory stay owned by the caller.
USER ci
