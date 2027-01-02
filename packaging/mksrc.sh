#!/bin/sh
# mksrc.sh DIR: a clean copy of the MattX sources in DIR (what git tracks plus new, not yet added source files;
# in an unpacked tarball, everything)
set -e
TOP=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$1"
cd "$TOP"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    # no other untracked files: old objects and test programs must not get into a package
    { git ls-files -z
      git ls-files -z --others --exclude=/build/ --exclude=/dist/ --exclude='*.mod.c' -- '*.c' '*.h' '*.sh' packaging
    } | tar --null -cf - -T - | tar -xf - -C "$1"
else
    tar --exclude=./build --exclude=./dist --exclude='*.o' --exclude='*.ko' -cf - . | tar -xf - -C "$1"
fi
