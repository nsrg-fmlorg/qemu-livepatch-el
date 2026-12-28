# qemu-livepatch-el

A live patch for CVE-2026-137688 (vhost-net use after free) in the qemu-kvm
of AlmaLinux 9 and 10, put into a running QEMU process with `libcare-ctl`
of LibcarePlus.  It is for hosts where the virtual machines can be neither
restarted nor migrated.  Where they can, update qemu-kvm and do that
instead: it is the simpler and the better tested way.

The patch is made for one build of qemu-kvm at a time, named by its build
ID.  `build` in Actions makes it for the qemu-kvm-core the distribution
ships on the day it runs, and tests it; the releases of this repository
hold what it made.

	AlmaLinux 9    qemu-kvm-core 10.1.0-24.el9_9.1.alma.1
	               build ID a2709683689b8b4bfb716020fff9e69a40e617c1
	AlmaLinux 10   qemu-kvm-core 10.1.0-28.el10_3.1.alma.2
	               build ID 932fcf0561f474d02a5b94ac559e283b4729db0f

## What it changes

A guest with a vhost-net device could get QEMU to tell the kernel to run a
queue whose rings had not been given to it again, or whose rings lay in a
buffer on QEMU's heap instead of in guest memory.  The patch replaces six
functions of QEMU (`patches/el/qemu-10.1.0.functions`) with ones built from
`patches/el/qemu-10.1.0-cve-2026-137688.patch`, so that

- QEMU remembers for each queue whether the kernel was given its rings, and
  attaches the tap device only to a queue for which it was;
- rings that are not in guest RAM are refused;
- enabling a queue that is already enabled is refused;
- a queue that fails to restart is stopped alone, not the device around it.

The fix is not in a QEMU release yet.  The patch here follows the seven
patches Proxmox carries in pve-qemu (`patches/pve/`, from commit ce51aa7),
rewritten for QEMU 10.1.0 and for a process that is already running: the
state of a queue is kept in a byte of padding of `struct vhost_virtqueue`,
so that no structure changes size.  One thing is stricter than in those
patches: a queue whose descriptor table is at address 0 is not started for
a virtio 1.0 guest either.

## Using it

On the host, as root:

	rpm -q qemu-kvm-core
	dnf install epel-release && dnf install libunwind
	./libcare-ctl patch -p <pid of qemu-kvm> <build id>.kpatch
	./libcare-ctl info -p <pid of qemu-kvm>

`libcare-ctl` refuses a patch whose build ID is not that of the process.
A process started before qemu-kvm was last updated runs the older build,
which is the one that counts: `eu-readelf -n /proc/<pid>/exe` shows it.
The process is stopped while the patch goes in, 8 to 20 milliseconds in the
tests.

To take it out again:

	./libcare-ctl unpatch -p <pid of qemu-kvm> -i c137688

The patch lives in the process.  A QEMU started later needs it again, or
the fixed package.

## What was tested

`ci/vmtest.sh` runs a guest under the distribution's qemu-kvm with
vhost-net and KVM, and records with a kprobe what QEMU tells the host
kernel.  The guest (`tests/guest/vqtest.c`) drives the device through its
registers: it sends frames, does one thing a driver never does, and then
brings the device up properly again.  Each case runs on an unpatched QEMU,
which has to show the fault, and on one that gets the patch while the guest
is sending, which must not show it and has to go on working.

- device reset, then the transmit queue enabled without rings
- queue reset, then the queue enabled without rings
- queue reset, then the queue enabled with rings outside guest RAM
- a running queue enabled a second time
- queues set up through the legacy registers, one then enabled through the
  modern ones
- a queue that never ran reset while the device is stopped (two pairs of
  queues)
- nothing wrong at all, with the patch taken out and put in again
- a migration of the patched guest to a file

The reset of a queue that never ran ends an unpatched qemu-kvm with a
segmentation fault; with the patch it goes on.  No exploit is used: the
test looks at the requests that reach the kernel.

## What it does not do

- It does not undo what happened before.  If a guest already got the
  kernel to run a queue on stale rings, that queue stays as it is until
  the guest resets it or the device.
- A queue started before the patch went in has no recorded state.  Until
  it is next started or stopped QEMU judges it the way it did before, by
  the address of its descriptor table.
- Only vhost-net with a tap device is covered.  vhost-user, vhost-vdpa,
  vhost-scsi and vhost-vsock go through some of the replaced functions and
  were not tested.
- Not tested: a guest running the Linux virtio_net driver under load for a
  long time, devices behind a vIOMMU, anything but x86_64.
- The new code has no unwind information.  A debugger or a core dump shows
  frames inside it poorly, and `libcare-ctl unpatch` cannot tell whether a
  thread is inside a helper the new functions call.  Unpatch a guest whose
  network is idle if there is a choice.

## How the patch is made

qemu-kvm is built with clang, ThinLTO and SafeStack, so the patch-making
half of LibcarePlus, which compares the assembly gcc writes, cannot be
used.  `ci/build.sh` does this instead:

1. `ci/checkfuncs.sh` looks in the debuginfo of the shipped binary for
   copies of the changed functions inlined into functions that stay, and
   for functions the optimizer gave another calling convention.  Either
   stops the build.  `vhost_memory_map()` is such a function; it is left
   alone and its only caller is replaced.
2. The source package is configured the way the distribution builds it and
   the patch is applied.
3. `tools/recompile.py` compiles the four changed files with the build's
   own options, without LTO and SafeStack and with a section for each
   function.
4. `tools/mkkpatch.py` links the replaced functions, and what only they
   need, into the object `kpatch_make` wraps.  Everything else, including
   all data that can be written, is bound to the addresses of the running
   binary, taken from its debuginfo.

`ci/selftest.sh` does the same to a small program, to test the tools
without building anything of QEMU.

LibcarePlus is used at commit 9ce8b55bb939 of
https://github.com/openeuler-mirror/libcareplus.
