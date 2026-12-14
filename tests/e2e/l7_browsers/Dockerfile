# The browsers l7_browsers.py drives through the gateway: Debian's
# Chromium and Firefox ESR, and NSS's certutil to make them trust the
# test's CA. The harness never runs this image with docker's network:
# it exports the file system and runs each browser chrooted in the
# bench's client namespace.
#
#   docker build -t f-l7-browsers:test tests/e2e/l7_browsers
FROM debian:trixie
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    chromium firefox-esr libnss3-tools ca-certificates fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*
