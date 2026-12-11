#!/bin/sh

set -e

KP="${1:-$KP}"
if [ -z "$KP" ]; then
    echo "error: KernelPatch path not set" >&2
    echo "usage: KP=/path/to/KernelPatch ./build.sh" >&2
    exit 1
fi

if [ ! -d "$KP/linux/include" ]; then
    echo "error: $KP/linux/include not found" >&2
    echo "run: git submodule update --init --recursive" >&2
    exit 1
fi

CC="${CC:-clang}"
OUT="${OUT:-MioKPM.kpm}"

CFLAGS="-nostdinc -fno-pic -fno-PIC -fno-pie -fno-stack-protector \
        -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-exceptions \
        -fno-semantic-interposition -U_FORTIFY_SOURCE -fno-common \
        -fvisibility=hidden -ffreestanding -O2 -Wall"

INC="-I. -I$KP -I$KP/include -I$KP/patch/include \
     -I$KP/linux/include -I$KP/linux/arch/arm64/include \
     -I$KP/linux/tools/arch/arm64/include"

TARGET="--target=aarch64-linux-gnu"

OBJS=""
for src in MioKPM mio_core mio_hooks mio_storage; do
    $CC $TARGET $CFLAGS $INC -c -o "$src.o" "$src.c"
    OBJS="$OBJS $src.o"
done

$CC $TARGET -nostdlib -r -o "$OUT" $OBJS

if command -v llvm-strip >/dev/null 2>&1; then
    llvm-strip -g --strip-unneeded --strip-debug \
        --remove-section=.comment --remove-section=.note.GNU-stack "$OUT"
fi

rm -f $OBJS
