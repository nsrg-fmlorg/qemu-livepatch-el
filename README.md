# qemu-livepatch-el

Live patches for the qemu-kvm of AlmaLinux 9 and 10, applied to a running
QEMU process with LibcarePlus, for hosts where the virtual machines can be
neither stopped nor migrated.

The first target is CVE-2026-137688 (vhost-net use after free).

**Nothing here is ready to use yet.**  The repository holds the fixes as
Proxmox ships them (`patches/pve/`, from pve-qemu ce51aa7) and a job that
reports how the distribution's binary is built.
