FROM gcr.io/oss-fuzz-base/base-builder@sha256:b2ac08d613b128064d77f5622ac363cbf6818329be6d3f1852a9728a998abd0a

# libusb headers for src/core/logger.cpp; zip and python3 to package the
# generated seed corpora. The base image already provides clang and libc++.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libusb-1.0-0-dev \
    pkg-config \
    python3 \
    zip && \
    rm -rf /var/lib/apt/lists/*

COPY . $SRC/odin4
WORKDIR $SRC/odin4
COPY .clusterfuzzlite/build.sh $SRC/build.sh
