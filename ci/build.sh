#!/bin/sh
#
# Build the live patch for the qemu-kvm this release distributes today.
# Run inside the release's container; leaves the result in OUT.
#
set -eu

TOP=$(cd "$(dirname "$0")/.." && pwd)
W=${1:-/tmp/build}
OUT=${2:-/tmp/out}
ID=c137688
PATCH=$TOP/patches/el/qemu-10.1.0-cve-2026-137688.patch
FUNCS=$(grep -v '^#' "$TOP/patches/el/qemu-10.1.0.functions")
SOURCES="hw/virtio/virtio-pci.c hw/virtio/vhost.c hw/virtio/vhost-backend.c
    hw/net/vhost_net.c"

mkdir -p "$W" "$OUT"
cd "$W"

sh "$TOP/ci/libcare.sh" "$W/libcare"
PATH=$W/libcare/src:$PATH

dnf -y -q install dnf-plugins-core rpm-build gdb patch >/dev/null
dnf -y -q install qemu-kvm-core >/dev/null
dnf -y -q debuginfo-install qemu-kvm-core >/dev/null
NVR=$(rpm -q --qf '%{VERSION}-%{RELEASE}' qemu-kvm-core)
QEMU=/usr/libexec/qemu-kvm
DBG=$(find /usr/lib/debug -name "qemu-kvm-$NVR*.debug" | head -1)
BUILDID=$(eu-readelf -n $QEMU | sed -n 's/.*Build ID: //p')
echo "qemu-kvm $NVR, build id $BUILDID"
test -n "$DBG"

# An inlined copy of a changed function is a place the patch has to reach
# too.  gdb lists every place a function's code was put, with the function
# around it.
status=0
for f in $FUNCS; do
	gdb -q -batch -ex "break $f" -ex "info breakpoints" "$DBG" 2>/dev/null |
	    sed -n 's/.* in \([A-Za-z0-9_.]*\) at .*/\1/p' | sort -u >where.txt
	for g in $(cat where.txt); do
		g=${g%%.llvm.*}
		if ! echo "$FUNCS" | grep -q -x "$g"; then
			echo "FAIL: $f is inlined into $g"
			status=1
		fi
	done
	echo "$f: $(tr '\n' ' ' <where.txt)"
done
[ $status = 0 ]

dnf -q download --source qemu-kvm
ls qemu-kvm-"$NVR"*.src.rpm
rpm -i --define "_topdir $W/rpmbuild" qemu-kvm-"$NVR"*.src.rpm 2>/dev/null
SPEC=$W/rpmbuild/SPECS/qemu-kvm.spec
dnf -y -q builddep --enablerepo=crb "$SPEC" >/dev/null

# Stop after configure: the objects are compiled below, one by one.
rpmbuild --define "_topdir $W/rpmbuild" --define "make_build /bin/true" \
    -bc "$SPEC" >rpmbuild.log 2>&1 || :
SRC=$W/rpmbuild/BUILD/qemu-10.1.0
B=$SRC/qemu_kvm_build
test -f "$B/compile_commands.json" || { tail -40 rpmbuild.log; exit 1; }

(cd "$SRC" && patch -p1 --no-backup-if-mismatch <"$PATCH")

mkdir -p objs
# Have ninja make the objects of the build itself first: that generates the
# headers they include, and shows that the patched sources compile with the
# options of the distribution.
python3 - "$B" $SOURCES >targets.txt <<'PY'
import json, os, sys
cmds = json.load(open(os.path.join(sys.argv[1], 'compile_commands.json')))
for src in sys.argv[2:]:
    print([c['output'] for c in cmds
           if os.path.normpath(c['file']).endswith('/' + src)][0])
PY
ninja -C "$B" $(cat targets.txt) >ninja.log 2>&1 || { tail -40 ninja.log; exit 1; }
python3 "$TOP/tools/recompile.py" "$B" "$W/objs" $SOURCES >recompile.log 2>&1 ||
    { tail -40 recompile.log; exit 1; }

replace=
for f in $FUNCS; do
	replace="$replace --replace $f"
done
python3 "$TOP/tools/mkkpatch.py" --debuginfo "$DBG" $replace \
    --report "$OUT/report.txt" -o "$W/patch.elf" objs/*.o
cat "$OUT/report.txt"
kpatch_make -b "$BUILDID" -i $ID -o "$OUT/$BUILDID.kpatch" "$W/patch.elf"
echo "$NVR $BUILDID" >"$OUT/target.txt"
cp "$W/libcare/src/libcare-ctl" "$OUT/"
ls -l "$OUT"
