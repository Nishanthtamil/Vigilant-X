# Vigilant-X pinned toolchain image (Phase 1).
#
#   docker build -f docker/Dockerfile -t vigilant-x:dev .
#
# What is pinned, and how:
#   * base image by digest; apt by Ubuntu archive snapshot (APT_SNAPSHOT), so
#     `apt-get install` resolves the same package versions on every build;
#   * ESBMC and IKOS by tag *and* commit (checked after clone);
#   * Clang 18 (frontend helper, replay) and Clang 14 (IKOS needs 14.0.x).
#
# Licensing (CLAUDE.md): engines run as separate processes and ship as
# separate binaries. ESBMC is built from source with Z3 and Bitwuzla only:
# MathSAT, Boolector, CVC4/5, Yices and external-solver bridges are off. IKOS
# is NOSA 1.3; its source location is recorded in THIRD_PARTY_LICENSES.

ARG UBUNTU=ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ARG APT_SNAPSHOT=20261201T000000Z

# ─────────────────────────────────────────────────────────────────────────────
FROM ${UBUNTU} AS base
ARG APT_SNAPSHOT
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
# snapshot.ubuntu.com is slow and returns transient 5xx errors; retry instead
# of failing the build (the pinned versions are unaffected).
RUN printf 'Acquire::Retries "20";\nAcquire::Retries::Delay::Maximum "60";\nAcquire::http::Timeout "120";\nAcquire::https::Timeout "120";\n' \
      > /etc/apt/apt.conf.d/80-vigilant-retries
# The snapshot archive is HTTPS-only, so the trust store comes first, from the
# regular archive. Every other package comes from the snapshot.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && apt-get update --snapshot ${APT_SNAPSHOT} \
 && apt-get install -y --no-install-recommends --snapshot ${APT_SNAPSHOT} \
      git cmake ninja-build python3 python3-venv \
      gcc g++ clang-18 llvm-18-dev libclang-18-dev libclang-cpp18-dev \
 && rm -rf /var/lib/apt/lists/*

# ─────────────────────────────────────────────────────────────────────────────
FROM base AS esbmc
ARG APT_SNAPSHOT
ARG ESBMC_TAG=v8.8
ARG ESBMC_COMMIT=63cdd6b913795b65e345b9f20748b5d86f6302b7
RUN apt-get update --snapshot ${APT_SNAPSHOT} \
 && apt-get install -y --no-install-recommends --snapshot ${APT_SNAPSHOT} \
      gcc-14 g++-14 bison flex gperf libboost-date-time-dev \
      libboost-program-options-dev libboost-iostreams-dev libboost-system-dev \
      libboost-filesystem-dev libgmp-dev libmpfr-dev libz3-dev libbz2-dev liblzma-dev \
      meson pkg-config python3-pip gcc-multilib \
 && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch ${ESBMC_TAG} https://github.com/esbmc/esbmc.git /src/esbmc \
 && test "$(git -C /src/esbmc rev-parse HEAD)" = "${ESBMC_COMMIT}"
# ESBMC's build installs Bitwuzla into _deps/bitwuzla-build, with its .pc file
# under lib64/pkgconfig. CMake on Ubuntu only searches lib/pkgconfig of
# CMAKE_PREFIX_PATH, so name the directory for pkg-config explicitly.
ENV PKG_CONFIG_PATH=/build/esbmc/_deps/bitwuzla-build/lib64/pkgconfig
RUN cmake -S /src/esbmc -B /build/esbmc -G Ninja \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/esbmc \
      -DCMAKE_C_COMPILER=gcc-14 -DCMAKE_CXX_COMPILER=g++-14 \
      -DLLVM_DIR=/usr/lib/llvm-18/lib/cmake/llvm -DClang_DIR=/usr/lib/cmake/clang-18 \
      -DBUILD_STATIC=OFF -DDOWNLOAD_DEPENDENCIES=ON \
      -DENABLE_Z3=ON -DENABLE_BITWUZLA=ON \
      -DENABLE_MATHSAT=OFF -DENABLE_BOOLECTOR=OFF -DENABLE_CVC4=OFF -DENABLE_CVC5=OFF \
      -DENABLE_YICES=OFF -DENABLE_SMTLIB=OFF -DENABLE_BITWUZLLOB=OFF -DENABLE_NEUROSYM=OFF \
      -DENABLE_GOTO_CONTRACTOR=OFF -DENABLE_LLM=OFF \
      -DENABLE_PYTHON_FRONTEND=OFF -DENABLE_SOLIDITY_FRONTEND=OFF \
      -DENABLE_JIMPLE_FRONTEND=OFF -DENABLE_LD_FRONTEND=OFF \
      -DBUILD_TESTING=OFF -DENABLE_REGRESSION=OFF \
 && cmake --build /build/esbmc \
 && cmake --install /build/esbmc
# Checks in their own layer, so a failing check does not discard the build.
# ESBMC prints its verdict on stderr, hence 2>&1. Each allowed solver must
# both prove a safe program and refute an unsafe one.
RUN /opt/esbmc/bin/esbmc --version \
 && printf 'int main(void){return 0;}\n' > /tmp/ok.c \
 && printf 'int main(void){int a[2]; int i = 2; return a[i];}\n' > /tmp/bad.c \
 && for s in mathsat boolector cvc5 yices; do \
      /opt/esbmc/bin/esbmc /tmp/ok.c --$s 2>&1 | grep -q 'has not been built' \
      || { echo "ESBMC unexpectedly has solver $s"; exit 1; }; done \
 && for s in z3 bitwuzla; do \
      /opt/esbmc/bin/esbmc /tmp/ok.c --$s 2>&1 | grep -q 'VERIFICATION SUCCESSFUL' \
      || { echo "solver $s did not prove the safe program"; exit 1; }; \
      /opt/esbmc/bin/esbmc /tmp/bad.c --$s 2>&1 | grep -q 'VERIFICATION FAILED' \
      || { echo "solver $s did not refute the unsafe program"; exit 1; }; done

# ─────────────────────────────────────────────────────────────────────────────
FROM base AS ikos
ARG APT_SNAPSHOT
ARG IKOS_TAG=v3.5
ARG IKOS_COMMIT=1d98c65d282554ffb6997dba67b0f8e41e22e169
RUN apt-get update --snapshot ${APT_SNAPSHOT} \
 && apt-get install -y --no-install-recommends --snapshot ${APT_SNAPSHOT} \
      libgmp-dev libboost-dev libboost-filesystem-dev libboost-thread-dev \
      libboost-test-dev python3-pygments libsqlite3-dev libtbb-dev zlib1g-dev \
      libedit-dev llvm-14 llvm-14-dev llvm-14-tools clang-14 \
 && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch ${IKOS_TAG} https://github.com/NASA-SW-VnV/ikos.git /src/ikos \
 && test "$(git -C /src/ikos rev-parse HEAD)" = "${IKOS_COMMIT}"
RUN cmake -S /src/ikos -B /build/ikos -G Ninja \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/ikos \
      -DLLVM_CONFIG_EXECUTABLE=/usr/lib/llvm-14/bin/llvm-config \
 && cmake --build /build/ikos \
 && cmake --install /build/ikos \
 && /opt/ikos/bin/ikos --version

# ─────────────────────────────────────────────────────────────────────────────
FROM base AS runtime
ARG APT_SNAPSHOT
# Runtime libraries for the engines, Clang 14 for IKOS's own front end, and
# sanitizer runtimes for witness replay.
RUN apt-get update --snapshot ${APT_SNAPSHOT} \
 && apt-get install -y --no-install-recommends --snapshot ${APT_SNAPSHOT} \
      libboost-program-options1.83.0 libboost-iostreams1.83.0 libboost-filesystem1.83.0 \
      libboost-thread1.83.0 libgmp10 libgmpxx4ldbl libmpfr6 libz3-4 libsqlite3-0 libtbb12 libedit2 \
      python3-pygments llvm-14 clang-14 libclang-rt-18-dev \
 && rm -rf /var/lib/apt/lists/*
COPY --from=esbmc /opt/esbmc /opt/esbmc
COPY --from=ikos /opt/ikos /opt/ikos
COPY --from=esbmc /src/esbmc/COPYING /usr/share/vigilant-x/licenses/ESBMC-COPYING
COPY --from=ikos /src/ikos/LICENSE.txt /usr/share/vigilant-x/licenses/IKOS-LICENSE.txt
ENV PATH=/opt/vigilant/venv/bin:/opt/esbmc/bin:/opt/ikos/bin:${PATH}

WORKDIR /opt/vigilant/src
COPY pyproject.toml README.md THIRD_PARTY_LICENSES ./
COPY vigilant/ vigilant/
COPY stubs/ stubs/
RUN cmake -S vigilant/native -B vigilant/native/build -G Ninja \
      -DCMAKE_CXX_COMPILER=clang++-18 -DLLVM_DIR=/usr/lib/llvm-18/lib/cmake/llvm \
 && cmake --build vigilant/native/build \
 && python3 -m venv /opt/vigilant/venv \
 && /opt/vigilant/venv/bin/pip install --no-cache-dir . \
 && cp THIRD_PARTY_LICENSES /usr/share/vigilant-x/
# The analysed program may be run here (replay). Use `docker run --network none`.
ENV VIGILANT_SANDBOX=1
ENV VIGILANT_STUBS=/opt/vigilant/src/stubs/libc.c
ENV VIGILANT_FACTS=/opt/vigilant/src/vigilant/native/build/vigilant-facts

# Run both engines in the final image, so a runtime library missing here (the
# build stages have more installed) fails the build instead of the first scan.
RUN cd /tmp \
 && printf 'int main(void){int a[2] = {0}; return a[1];}\n' > ok.c \
 && printf 'int main(void){int a[2] = {0}; int i = 2; return a[i];}\n' > bad.c \
 && ikos ok.c 2>&1 | grep -q 'The program is SAFE' \
 && ikos bad.c 2>&1 | grep -q 'The program is definitely UNSAFE' \
 && esbmc ok.c 2>&1 | grep -q 'VERIFICATION SUCCESSFUL' \
 && esbmc bad.c 2>&1 | grep -q 'VERIFICATION FAILED' \
 && rm -f ok.c bad.c output.db

# Record exactly what is inside, for verdict provenance.
RUN { echo "clang: $(clang-18 --version | head -1)"; \
      echo "esbmc: $(esbmc --version)"; \
      echo "ikos: $(ikos --version | head -1)"; } > /usr/share/vigilant-x/TOOL_VERSIONS \
 && cat /usr/share/vigilant-x/TOOL_VERSIONS

WORKDIR /work
ENTRYPOINT ["vigilant-x"]
