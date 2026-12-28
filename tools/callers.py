#!/usr/bin/env python3
#
# callers.py binary debuginfo function allowed...
#
# Fail if an instruction outside the allowed functions refers to the start
# of the function: a call, a jump, or its address being taken.
#

import re
import subprocess
import sys


def symbols(debuginfo):
    out = subprocess.run(['nm', '-S', debuginfo], check=True,
                         capture_output=True, text=True).stdout
    syms = []
    for line in out.splitlines():
        f = line.split()
        if len(f) == 4 and f[2] in 'tT':
            syms.append((int(f[0], 16), int(f[1], 16),
                         re.sub(r'\.llvm.*$', '', f[3])))
    return syms


def main():
    binary, debuginfo, func = sys.argv[1:4]
    allowed = set(sys.argv[4:]) | {func}
    syms = symbols(debuginfo)
    starts = [a for a, _, n in syms if n == func]
    if len(starts) != 1:
        print('FAIL: %d functions named %s' % (len(starts), func))
        sys.exit(1)
    target = re.compile(r'\b%x\b' % starts[0])
    ranges = [(a, a + l) for a, l, n in syms if n in allowed]

    out = subprocess.run(['objdump', '-d', '--no-show-raw-insn', binary],
                         check=True, capture_output=True, text=True).stdout
    insn = re.compile(r'^\s*([0-9a-f]+):\s+(.*)$')
    bad = seen = 0
    for line in out.splitlines():
        m = insn.match(line)
        if m is None or not target.search(m.group(2)):
            continue
        seen += 1
        at = int(m.group(1), 16)
        if not any(a <= at < b for a, b in ranges):
            print('FAIL: %s is referred to from %#x: %s' %
                  (func, at, m.group(2).strip()))
            bad += 1
    print('%s: %d references, %d from outside' % (func, seen, bad))
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
