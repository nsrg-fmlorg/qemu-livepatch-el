#!/usr/bin/env python3
#
# Compile source files of a configured QEMU build tree again, with the
# options the build uses for them, into objects mkkpatch can take: machine
# code instead of LTO bitcode, one section per function and variable, and no
# SafeStack, whose stack pointer is a thread-local variable the patch has no
# way to reach.
#

import json
import os
import shlex
import subprocess
import sys

DROP = ('-flto', '-ffat-lto-objects', '-fno-fat-lto-objects',
        '-fsanitize=safe-stack', '-MD')
DROP_WITH_ARG = ('-MQ', '-MF', '-o')
ADD = ['-fno-lto', '-ffunction-sections', '-fdata-sections',
       '-fno-omit-frame-pointer', '-g0']


def main():
    if len(sys.argv) < 4:
        sys.exit('usage: recompile.py BUILDDIR OUTDIR SOURCE...')
    builddir, outdir = sys.argv[1], sys.argv[2]
    with open(os.path.join(builddir, 'compile_commands.json')) as f:
        commands = json.load(f)
    for source in sys.argv[3:]:
        found = [c for c in commands
                 if os.path.normpath(c['file']).endswith('/' + source)]
        if not found:
            sys.exit('%s: not compiled by this build' % source)
        if len(found) > 1:
            print('%s: compiled %d times; taking %s' %
                  (source, len(found), found[0]['output']))
        entry = found[0]
        args = shlex.split(entry['command'])
        out = []
        skip = False
        for arg in args:
            if skip:
                skip = False
            elif arg in DROP_WITH_ARG:
                skip = True
            elif not arg.startswith(DROP):
                out.append(arg)
        obj = os.path.join(outdir, source.replace('/', '_') + '.o')
        out += ADD + ['-o', obj]
        print(' '.join(shlex.quote(a) for a in out))
        subprocess.run(out, cwd=entry['directory'], check=True)


if __name__ == '__main__':
    main()
