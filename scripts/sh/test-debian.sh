#!/bin/sh
# All package installation is confined to a throw-away Debian test container.
set -eu
test -f /.dockerenv
test "${RAX_TEST_CONTAINER:-}" = "1"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -qq -y --no-install-recommends /packages/*.deb python3 xdotool xvfb \
    weston fonts-dejavu-core fonts-noto-cjk mesa-vulkan-drivers libxkbcommon-x11-0
cp -R /input /tmp/check
chown -R nobody:nogroup /tmp/check
cd /tmp/check
runuser -u nobody -- env HOME=/tmp/check python3 -B -m scripts.python.debian
