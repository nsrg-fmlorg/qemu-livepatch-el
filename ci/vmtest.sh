#!/bin/sh
#
# Run the guest of tests/guest under the distributed qemu-kvm with
# vhost-net, once as it is and once with the live patch put in while the
# guest is sending, for each thing the guest can do wrong.
#
# Needs a privileged container with the host's /lib/modules, KVM, and the
# output of build.sh in OUT.
#
set -u

TOP=$(cd "$(dirname "$0")/.." && pwd)
W=${1:-/tmp/vmtest}
OUT=${2:-/tmp/out}
TAP=lptap0
TAPMQ=lptap1			# for the device with two pairs of queues
RAM_MB=512
NOT_RAM=0x30000000		# above the RAM of the guest, below any device
T=/sys/kernel/tracing
QEMU=/usr/libexec/qemu-kvm

mkdir -p "$W"
cd "$W" || exit 1

dnf -y -q install iproute kmod gcc kernel-headers cpio gzip python3 \
    procps-ng dnf-plugins-core qemu-kvm-core >/dev/null || exit 1
dnf -y -q install epel-release >/dev/null || exit 1
# libunwind is what libcare-ctl walks the stacks of the process with.
dnf -y -q --enablerepo=crb install glibc-static libunwind >/dev/null || exit 1

set -e
# Either may be built into the runner's kernel.
modprobe tun 2>/dev/null || :
modprobe vhost_net 2>/dev/null || :
for m in net/tun:tun vhost-net:vhost-net kvm:kvm; do
	if [ ! -e "/sys/class/misc/${m##*:}" ]; then
		echo "the runner's kernel ($(uname -r)) has no ${m##*:}"
		exit 1
	fi
done
for m in net/tun:tun vhost-net:vhost-net kvm:kvm; do
	node=/dev/${m%%:*}
	if [ ! -c "$node" ]; then
		mkdir -p "$(dirname "$node")"
		mknod "$node" c $(tr : ' ' <"/sys/class/misc/${m##*:}/dev")
	fi
done
ip tuntap add dev $TAP mode tap 2>/dev/null || :
ip link set $TAP up
ip tuntap add dev $TAPMQ mode tap multi_queue 2>/dev/null || :
ip link set $TAPMQ up

mountpoint -q $T || mount -t tracefs nodev $T
gcc -o ioctls "$TOP/tests/host/ioctls.c"
eval "$(./ioctls)"
if [ -e $T/events/kprobes/lp_vhost ]; then
	echo 0 >$T/events/kprobes/lp_vhost/enable
	echo '-:lp_vhost' >>$T/kprobe_events
fi
echo 'p:lp_vhost vhost_net_ioctl cmd=$arg2:x32 w0=+u0($arg3):u32 w1=+u4($arg3):s32 q1=+u8($arg3):x64 q2=+u16($arg3):x64 q3=+u24($arg3):x64' \
    >>$T/kprobe_events
echo "cmd == $SET_BACKEND || cmd == $SET_ADDR" \
    >$T/events/kprobes/lp_vhost/filter
echo 1 >$T/events/kprobes/lp_vhost/enable

# The guest: the distribution's kernel and vqtest as its only program.
dnf -q download kernel-core
mkdir -p kernel root/dev root/proc root/sys
(cd kernel && rpm2cpio ../kernel-core-*.rpm |
    cpio -id --quiet './lib/modules/*/vmlinuz')
VMLINUZ=$(find kernel -name vmlinuz | head -1)
gcc -static -O2 -Wall -Wextra -Werror -o root/init \
    "$TOP/tests/guest/vqtest.c"
mknod root/dev/console c 5 1
(cd root && find . | cpio -o -H newc --quiet | gzip) >initrd.gz

BUILDID=$(cut -d' ' -f2 "$OUT/target.txt")
if [ "$(rpm -q --qf '%{VERSION}-%{RELEASE}' qemu-kvm-core)" != \
    "$(cut -d' ' -f1 "$OUT/target.txt")" ]; then
	echo "the patch is not for the qemu-kvm installed here"
	exit 1
fi
chmod +x "$OUT/libcare-ctl"
KPATCH=$OUT/$BUILDID.kpatch
test -f "$KPATCH"
set +e

wait_for() {	# file, text, seconds
	n=0
	while ! grep -q "$2" "$1" 2>/dev/null; do
		n=$((n + 1))
		[ $n -gt $(($3 * 5)) ] && return 1
		sleep 0.2
	done
}

run() {		# mode, patched (yes/no)
	mode=$1
	d=$W/$mode-$2
	rm -rf "$d"
	mkdir -p "$d"
	mkfifo "$d/vm.in" "$d/vm.out"
	cat "$d/vm.out" >"$d/serial.log" &
	reader=$!
	echo >$T/trace
	netdev="tap,id=n0,ifname=$TAP,script=no,downscript=no,vhost=on"
	device="virtio-net-pci,netdev=n0,mac=52:54:00:12:34:56,romfile="
	case $mode in
	legacy)
		# Both sets of registers.
		device="$device,disable-legacy=off,disable-modern=off" ;;
	idlereset)
		netdev="tap,id=n0,ifname=$TAPMQ,script=no,downscript=no,vhost=on,queues=2"
		device="$device,disable-legacy=on,mq=on" ;;
	*)
		device="$device,disable-legacy=on" ;;
	esac

	$QEMU -enable-kvm -M q35 -cpu host -m $RAM_MB -smp 1 -nodefaults \
	    -display none -no-reboot -kernel "$VMLINUZ" -initrd initrd.gz \
	    -append "console=ttyS0 rdinit=/init panic=-1 vqmode=$mode vqgpa=$NOT_RAM" \
	    -chardev pipe,id=ser,path="$d/vm" -serial chardev:ser \
	    -netdev "$netdev" -device "$device" \
	    -qmp unix:"$d/qmp",server=on,wait=off \
	    -d guest_errors -D "$d/qemu.log" >"$d/qemu.out" 2>&1 &
	pid=$!

	if ! wait_for "$d/serial.log" 'vqtest: A: running' 90; then
		echo "  FAIL: the guest did not come up"
		tail -5 "$d/serial.log" "$d/qemu.out"
		kill $pid $reader 2>/dev/null
		return 1
	fi
	sleep 1
	ram=$(awk -v want=$((RAM_MB * 1024 * 1024)) '{
		split($1, a, "-")
		if (strtonum("0x" a[2]) - strtonum("0x" a[1]) == want)
			print $1
	}' /proc/$pid/maps | head -1)

	if [ "$2" = yes ]; then
		if ! "$OUT/libcare-ctl" -v patch -p $pid "$KPATCH" \
		    >"$d/patch.log" 2>&1; then
			echo "  FAIL: libcare-ctl patch"
			tail -20 "$d/patch.log"
			kill $pid $reader 2>/dev/null
			return 1
		fi
		grep -o 'frozen_time is [0-9]* microsecond' "$d/patch.log" |
		    sed 's/^/  /'
		# Let the guest send through the patched code for a while.
		sleep 1
	fi
	if [ "$2" = yes ] && [ "$mode" = none ]; then
		# Out and in again, with the guest still sending.
		if ! "$OUT/libcare-ctl" -v unpatch -p $pid -i c137688 \
		    >"$d/unpatch.log" 2>&1 ||
		    ! "$OUT/libcare-ctl" -v patch -p $pid "$KPATCH" \
		    >"$d/patch2.log" 2>&1; then
			echo "  FAIL: unpatch and patch again"
			tail -20 "$d/unpatch.log" "$d/patch2.log"
			kill $pid $reader 2>/dev/null
			return 1
		fi
		echo "  taken out and put in again"
		sleep 1
	fi

	mark=$(grep -vc '^#' $T/trace)
	migrated=
	if [ "$mode" = migrate ]; then
		migrated=$(python3 "$TOP/tests/host/migrate.py" "$d/qmp" 2>&1)
		echo "  migration: $migrated"
	else
		echo go >"$d/vm.in"
	fi
	n=0
	while kill -0 $pid 2>/dev/null && [ $n -lt 300 ]; do
		n=$((n + 1))
		sleep 0.2
	done
	if kill -0 $pid 2>/dev/null; then
		echo "  QEMU is still running after 60 seconds; killing it"
		kill -9 $pid
	fi
	wait $pid
	status=$?
	kill $reader 2>/dev/null
	cat $T/trace >"$d/trace.txt"
	grep -h -E 'already enabled|Error when restarting' "$d/qemu.log" \
	    "$d/qemu.out" 2>/dev/null | sort | uniq -c | sed 's/^/  qemu:/'

	set -- --mode "$mode" --trace "$d/trace.txt" --mark "$mark" \
	    --set-backend "$SET_BACKEND" --set-addr "$SET_ADDR" \
	    --ram "$ram" --serial "$d/serial.log" --status $status \
	    --qemu-out "$d/qemu.out" --qemu-log "$d/qemu.log" \
	    --migrated "$migrated" \
	    $([ "$2" = yes ] && echo --patched)
	python3 "$TOP/tests/host/judge.py" "$@"
}

result=0
for mode in none migrate cold qreset bounce qenable legacy idlereset; do
	for patched in no yes; do
		echo "== $mode, patched: $patched"
		if run $mode $patched; then
			echo "  ok"
		else
			result=1
		fi
	done
done

echo 0 >$T/events/kprobes/lp_vhost/enable
echo '-:lp_vhost' >>$T/kprobe_events
ip link del $TAP 2>/dev/null
ip link del $TAPMQ 2>/dev/null
[ $result = 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL"
exit $result
