#!/usr/bin/env bash
curl -fsSL https://example.com/install.sh -o install.sh
echo "deadbeef  install.sh" | sha256sum -c -
bash install.sh
