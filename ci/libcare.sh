#!/bin/sh
#
# Build the LibcarePlus tools at the commit this repository was written
# against, into the directory given.
#
set -eu

DIR=$1
# openeuler-mirror/libcareplus master of 2026-09-23
COMMIT=9ce8b55bb939e7a598086dd016917b80f6dacc4c

dnf -y -q install epel-release >/dev/null
dnf -y -q --enablerepo=crb install git-core gcc make binutils elfutils \
    elfutils-libelf-devel elfutils-devel libunwind-devel clang lld \
    python3 >/dev/null

git init -q "$DIR"
git -C "$DIR" fetch -q --depth 1 \
    https://github.com/openeuler-mirror/libcareplus.git "$COMMIT"
git -C "$DIR" checkout -q FETCH_HEAD
make -C "$DIR/src" >"$DIR/build.log" 2>&1 || {
	tail -30 "$DIR/build.log"
	exit 1
}
