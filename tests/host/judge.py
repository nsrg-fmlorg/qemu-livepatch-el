#!/usr/bin/env python3
#
# Decide from what the host kernel saw whether QEMU handed vhost-net a ring
# it must not have.
#
# The trace is a kprobe on vhost_net_ioctl() that records the command and
# the start of its argument.  Two things are looked for after the guest was
# told to misbehave:
#
#   STALE    VHOST_NET_SET_BACKEND attaches a queue that got no
#            VHOST_SET_VRING_ADDR since it was last detached: the kernel
#            goes on with the rings of the previous run.
#   NOT-RAM  VHOST_SET_VRING_ADDR passes an address outside the mapping of
#            guest RAM: a bounce buffer on QEMU's heap.
#
# Enabling a queue that is already running gives the kernel nothing new,
# because it refuses to change a queue that has a backend.  What shows there
# is QEMU trying:
#
#   RESTART  "Error when restarting the queue" from an unpatched QEMU, and
#            the guest error about the enabled queue from a patched one.
#
# Two modes are about QEMU's own bookkeeping.  Enabling, through the modern
# registers, a queue that was set up through the legacy ones restarts a
# running queue as well (RESTART); a patched QEMU refuses with the same
# words and leaves the queue running.  Resetting a queue that never ran,
# while the device is stopped, makes an unpatched QEMU unmap what it never
# mapped:
#
#   CRASH    QEMU did not end with status 0.
#
# An unpatched QEMU has to show the one the mode is known to cause, or the
# test proves nothing; a patched one must show none and go on working.
#

import argparse
import re
import sys

EXPECT = {'cold': 'STALE', 'qreset': 'STALE', 'bounce': 'NOT-RAM',
          'qenable': 'RESTART', 'legacy': 'RESTART', 'idlereset': 'CRASH',
          'none': None, 'migrate': None}

FIELD = re.compile(r'(\w+)=(\S+)')


def findings(trace, mark, set_backend, set_addr, ram):
    fresh = {}
    found = []
    for n, line in enumerate(trace):
        if 'lp_vhost:' not in line:
            continue
        f = dict(FIELD.findall(line.split('lp_vhost:', 1)[1]))
        cmd = int(f['cmd'], 16)
        idx = int(f['w0'])
        if cmd == set_addr:
            fresh[idx] = True
            for name in ('q1', 'q2', 'q3'):
                addr = int(f[name], 16)
                if not ram[0] <= addr < ram[1] and n >= mark:
                    found.append(('NOT-RAM', idx, '%#x' % addr))
        elif cmd == set_backend:
            if int(f['w1']) < 0:
                fresh[idx] = False
            elif not fresh.get(idx) and n >= mark:
                found.append(('STALE', idx, 'fd %s' % f['w1']))
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--mode', required=True, choices=sorted(EXPECT))
    ap.add_argument('--patched', action='store_true')
    ap.add_argument('--trace', required=True)
    ap.add_argument('--mark', type=int, required=True,
                    help='lines of the trace before the guest was let go')
    ap.add_argument('--set-backend', type=lambda s: int(s, 0), required=True)
    ap.add_argument('--set-addr', type=lambda s: int(s, 0), required=True)
    ap.add_argument('--ram', required=True, help='START-END of guest RAM')
    ap.add_argument('--serial', required=True)
    ap.add_argument('--status', type=int, required=True)
    ap.add_argument('--qemu-out', required=True)
    ap.add_argument('--qemu-log', required=True)
    ap.add_argument('--migrated', default='',
                    help='how the migration ended, in mode migrate')
    args = ap.parse_args()

    ram = [int(x, 16) for x in args.ram.split('-')]
    with open(args.trace) as f:
        trace = [l for l in f if not l.startswith('#')]
    with open(args.serial, errors='replace') as f:
        serial = f.read()

    seen = sum(1 for l in trace if 'lp_vhost:' in l)
    found = findings(trace, args.mark, args.set_backend, args.set_addr, ram)
    with open(args.qemu_out, errors='replace') as f:
        qemu_out = f.read()
    with open(args.qemu_log, errors='replace') as f:
        qemu_log = f.read()
    restarted = 'Error when restarting' in qemu_out
    if args.mode == 'qenable' and restarted:
        found.append(('RESTART', 1, 'QEMU restarted the running queue'))
    if args.mode == 'legacy' and restarted and not args.patched:
        found.append(('RESTART', 1, 'QEMU restarted the running queue'))
    if args.mode == 'idlereset' and args.status != 0 and not args.patched:
        found.append(('CRASH', 3, 'status %d' % args.status))
    kinds = sorted(set(k for k, _, _ in found))
    for kind, idx, what in found:
        print('  %s on queue %d (%s)' % (kind, idx, what))
    print('  %d ioctls traced, guest: %s' %
          (seen, ', '.join(re.findall(r'vqtest: (.*)', serial)) or 'silent'))

    problems = []
    if seen == 0:
        problems.append('the trace is empty')
    if args.mode == 'migrate':
        # The guest is left sending and ends with the migration.
        if args.migrated != 'completed':
            problems.append('the migration ended as "%s"' % args.migrated)
        if found:
            problems.append('unexpected ' + ', '.join(kinds))
        if args.status != 0:
            problems.append('QEMU ended with status %d' % args.status)
        for p in problems:
            print('  FAIL: ' + p)
        sys.exit(1 if problems else 0)
    if args.mode == 'idlereset' and not args.patched and 'CRASH' in kinds:
        # It died in phase B; there is nothing more to ask of it.
        sys.exit(0)
    if 'A: ok' not in serial:
        problems.append('the guest did not get through phase A')
    if 'SKIP' in serial:
        problems.append('the guest skipped the mode')
    if args.patched:
        if found:
            problems.append('a patched QEMU still shows ' + ', '.join(kinds))
        if 'C: ok' not in serial:
            problems.append('the device did not work afterwards')
        if args.status != 0:
            problems.append('QEMU ended with status %d' % args.status)
        if args.mode == 'qenable' and 'already enabled' not in qemu_log:
            problems.append('QEMU did not refuse to enable the queue again')
        if args.mode == 'legacy' and not restarted:
            problems.append('QEMU did not refuse to start the running queue')
    else:
        want = EXPECT[args.mode]
        if want is None:
            if found:
                problems.append('unexpected ' + ', '.join(kinds))
        elif want not in kinds:
            problems.append('an unpatched QEMU does not show %s, so this '
                            'mode tests nothing' % want)

    for p in problems:
        print('  FAIL: ' + p)
    sys.exit(1 if problems else 0)


if __name__ == '__main__':
    main()
