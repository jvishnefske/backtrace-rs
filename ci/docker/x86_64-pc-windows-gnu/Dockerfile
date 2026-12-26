FROM ubuntu:20.04
RUN apt-get update && apt-get install -y --no-install-recommends \
  gcc \
  libc6-dev \
  ca-certificates \
  gcc-mingw-w64-x86-64

# No need to run tests, we're just testing that it compiles
ENV CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=echo \
    CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc

# Run as an unprivileged user. ci/run-docker.sh also passes the caller's uid:gid with --user,
# so files written to the mounted target directory stay owned by the caller.
RUN useradd --create-home --shell /bin/bash ci
USER ci
