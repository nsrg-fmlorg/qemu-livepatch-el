#!/bin/sh
#
# Patch a small program built the way qemu-kvm is (clang, ThinLTO, PIE)
# while it runs, and take the patch out again.  This checks mkkpatch and
# libcare-ctl on this release without the hour a qemu-kvm takes.
#
set -eu

TOP=$(cd "$(dirname "$0")/.." && pwd)
W=${1:-/tmp/selftest}
ID=t0001

rm -rf "$W"
mkdir -p "$W"
cd "$W"

sh "$TOP/ci/libcare.sh" "$W/libcare"
PATH=$W/libcare/src:$PATH

CFLAGS="-O2 -g -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=2"
S=$TOP/tests/sample
clang $CFLAGS -flto=thin -fuse-ld=lld -pie -Wl,--export-dynamic \
    -Wl,--build-id=sha1 -o sample.debug "$S/main.c" "$S/lib.c"
strip -o sample sample.debug

# The check build.sh relies on has to see an inlined copy, and has to pass
# the sample as it is built above.
dnf -y -q install gdb llvm >/dev/null
clang $CFLAGS -DINLINABLE -flto=thin -fuse-ld=lld -pie -o inlined.debug \
    "$S/main.c" "$S/lib.c"
echo total >list.txt
if sh "$TOP/ci/checkfuncs.sh" inlined.debug inlined.debug list.txt \
    >inlined.log 2>&1; then
	cat inlined.log
	gdb -q -batch -ex "break total" -ex "info breakpoints" inlined.debug
	echo "FAIL: checkfuncs.sh does not see that total() was inlined"
	exit 1
fi
grep FAIL inlined.log
sh "$TOP/ci/checkfuncs.sh" sample sample.debug list.txt
clang $CFLAGS -DPATCHED -ffunction-sections -fdata-sections \
    -fno-omit-frame-pointer -c -o lib.patched.o "$S/lib.c"

python3 "$TOP/tools/mkkpatch.py" --debuginfo sample.debug --replace total \
    --report report.txt -o patch.elf lib.patched.o
cat report.txt
BUILDID=$(eu-readelf -n sample | sed -n 's/.*Build ID: //p')
kpatch_make -b "$BUILDID" -i $ID -o patch.kpatch patch.elf

./sample >out.txt 2>err.txt &
PID=$!
trap 'kill $PID 2>/dev/null || :' EXIT
sleep 1

before=$(wc -l <out.txt)
if [ "$(tail -1 out.txt)" != 3 ]; then
	echo "FAIL: the unpatched program does not print 3"
	exit 1
fi

libcare-ctl -v patch -p $PID patch.kpatch >patch.log 2>&1 || {
	tail -40 patch.log
	echo "FAIL: libcare-ctl patch"
	exit 1
}
sleep 1
kill -0 $PID || { echo "FAIL: the program died"; exit 1; }
last=$(tail -1 out.txt)
echo "before the patch: $before lines of 3; now: $last"
# 1000 + the count the original kept in its static variable
if [ "$last" -le $((1000 + before)) ] || [ "$last" -ge 2000 ]; then
	echo "FAIL: the patched function did not go on from the old count"
	exit 1
fi
if [ "$(grep -c 'first call after the patch' err.txt)" != 1 ]; then
	echo "FAIL: the state in the padding was not kept"
	exit 1
fi
grep -q -x -e zero -e one -e six -e many err.txt ||
    { echo "FAIL: no names on stderr"; exit 1; }

libcare-ctl -v unpatch -p $PID -i $ID >unpatch.log 2>&1 || {
	tail -40 unpatch.log
	echo "FAIL: libcare-ctl unpatch"
	exit 1
}
sleep 1
kill -0 $PID || { echo "FAIL: the program died after unpatch"; exit 1; }
if [ "$(tail -1 out.txt)" != 3 ]; then
	echo "FAIL: the original function is not back"
	exit 1
fi
echo "PASS"
