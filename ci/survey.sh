#!/bin/sh
#
# Report what a live patch for qemu-kvm has to deal with on this release:
# how the binary was built, what the code the fixes touch looks like, and
# whether the fixes apply as they are.  Run inside the release's container.
#
set -u

TOP=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-/tmp/survey}
mkdir -p "$OUT"

section() {
	printf '\n===== %s =====\n' "$*"
}

section "release"
cat /etc/redhat-release
uname -r

section "packages"
dnf -y -q install dnf-plugins-core rpm-build elfutils binutils dwarves \
    patch git-core gcc make findutils diffutils >/dev/null 2>&1
dnf -y -q install qemu-kvm-core >/dev/null 2>&1
rpm -q qemu-kvm-core gcc binutils
QEMU=/usr/libexec/qemu-kvm

section "binary"
ls -l $QEMU
eu-readelf -n $QEMU | grep -E 'Build ID|annobin' | head -3
readelf -p .comment "$QEMU" 2>&1 | head -8
readelf -h $QEMU | grep -E 'Type|Entry'
readelf -d $QEMU | grep -E 'FLAGS|BIND_NOW' | head
readelf -S -W $QEMU | grep -E ' \.(text|plt|plt\.sec|got|got\.plt|data|bss|rela\.[a-z]+) '
readelf -n $QEMU | grep -E 'IBT|SHSTK' | head -2

section "source"
cd "$OUT" || exit 1
dnf -q download --source qemu-kvm 2>&1 | tail -2
ls *.src.rpm
rpm -i --define "_topdir $OUT/rpmbuild" *.src.rpm 2>/dev/null
SPEC=$OUT/rpmbuild/SPECS/qemu-kvm.spec
grep -n -i -E 'toolchain|lto|safe-stack|cfi|^%global.*(cc|clang)|--cc=|--extra-cflags|--disable-pie|--enable-pie|-Wl,' \
    "$SPEC" | head -40
sed -n '15,45p' "$SPEC"

section "prep"
rpmbuild --define "_topdir $OUT/rpmbuild" --nodeps -bp "$SPEC" \
    >"$OUT/prep.log" 2>&1
echo "rpmbuild -bp: $?"
tail -3 "$OUT/prep.log"
SRC=$(find "$OUT/rpmbuild/BUILD" -name vhost_net.c -path '*/hw/net/*' \
    | head -1 | sed 's,/hw/net/vhost_net.c,,')
echo "source tree: $SRC"
cat "$SRC/VERSION"

section "pve patches, in order, on a copy"
cp -a "$SRC" "$OUT/try"
for p in "$TOP"/patches/pve/*.patch; do
	if (cd "$OUT/try" && patch -p1 --no-backup-if-mismatch <"$p" \
	    >"$OUT/patch.log" 2>&1); then
		echo "ok    $(basename "$p")"
	else
		echo "FAIL  $(basename "$p")"
	fi
	sed 's/^/        /' "$OUT/patch.log"
done

section "struct layout (debuginfo)"
dnf -y -q debuginfo-install qemu-kvm-core >/dev/null 2>&1
DBG=$(find /usr/lib/debug -name 'qemu-kvm*.debug' | head -1)
echo "debuginfo: $DBG"
dnf -y -q install gdb-minimal >/dev/null 2>&1 || dnf -y -q install gdb >/dev/null 2>&1
GDB=$(command -v gdb || echo /usr/libexec/gdb)
for s in vhost_virtqueue vhost_net VirtIOPCIQueue; do
	"$GDB" -q -batch -ex "ptype /o struct $s" "$DBG" 2>&1 | head -60
done
readelf --debug-dump=info "$DBG" 2>/dev/null | grep -m3 DW_AT_producer

section "symbols the fixes touch"
nm -S "$DBG" 2>/dev/null | grep -E ' [tT] (vhost_memory_map|vhost_vrings_map|vhost_vrings_unmap|vhost_virtqueue_start|do_vhost_virtqueue_stop|vhost_virtqueue_stop|vhost_dev_set_log|vhost_verify_ring_mappings|vhost_net_virtqueue_restart|vhost_net_virtqueue_reset|virtio_pci_common_write|virtio_queue_enabled|virtio_queue_enabled_legacy|memory_region_from_host|vhost_dev_start|vhost_dev_stop)(\.[a-z0-9.]+)?$'

mkdir -p "$OUT/files"
for f in hw/virtio/vhost.c hw/net/vhost_net.c hw/virtio/virtio-pci.c \
    hw/virtio/virtio.c include/hw/virtio/vhost.h \
    include/hw/virtio/virtio.h include/hw/virtio/virtio-pci.h; do
	mkdir -p "$OUT/files/$(dirname $f)"
	cp "$SRC/$f" "$OUT/files/$f"
done
cp "$SPEC" "$OUT/files/"

section "libcareplus"
cd "$OUT" || exit 1
git clone -q https://github.com/openeuler-mirror/libcareplus.git
git -C libcareplus log -1 --format='%H %cs'
dnf -y -q install elfutils-libelf-devel elfutils-devel >/dev/null 2>&1
dnf -y -q install epel-release >/dev/null 2>&1
dnf -y -q --enablerepo=crb install libunwind-devel >/dev/null 2>&1
rpm -q elfutils-libelf-devel libunwind-devel
make -C libcareplus/src >"$OUT/libcare-build.log" 2>&1
echo "make: $?"
tail -15 "$OUT/libcare-build.log"
ls -l libcareplus/src/libcare-ctl libcareplus/src/kpatch_gensrc 2>&1
