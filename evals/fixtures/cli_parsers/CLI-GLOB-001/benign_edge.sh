#!/bin/sh
set -eu
clean_dir() {
    TARGET_DIR="$1"
    rm -rf -- "$TARGET_DIR"
    printf 'removed %s\n' "$TARGET_DIR"
}
