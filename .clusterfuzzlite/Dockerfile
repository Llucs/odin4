FROM gcr.io/oss-fuzz-base/base-builder@sha256:b2ac08d613b128064d77f5622ac363cbf6818329be6d3f1852a9728a998abd0a

# zip and python3 package the generated seed corpora. Nothing else is needed:
# the targets link no system library beyond what the base image provides
# (the logger is built without libusb, which the runner image does not have).
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    zip && \
    rm -rf /var/lib/apt/lists/*

COPY . $SRC/odin4
WORKDIR $SRC/odin4
COPY .clusterfuzzlite/build.sh $SRC/build.sh
