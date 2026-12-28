#!/usr/bin/env python3
#
# Migrate the guest to nowhere through QMP and say how it ended.  With
# vhost running this turns dirty logging on and off for every started
# queue, which is vhost_dev_set_log(), one of the functions the patch
# replaces.
#

import json
import socket
import sys
import time


def main():
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(10)
    sock.connect(sys.argv[1])
    f = sock.makefile('rw')

    def command(name, **arguments):
        f.write(json.dumps({'execute': name, 'arguments': arguments}) + '\n')
        f.flush()
        while True:
            reply = json.loads(f.readline())
            if 'return' in reply or 'error' in reply:
                return reply

    json.loads(f.readline())			# the greeting
    command('qmp_capabilities')
    reply = command('migrate', uri='exec:cat >/dev/null')
    if 'error' in reply:
        sys.exit('migrate: %s' % reply['error'].get('desc'))
    status = 'unknown'
    for _ in range(300):
        status = command('query-migrate')['return'].get('status', 'none')
        if status in ('completed', 'failed', 'cancelled'):
            break
        time.sleep(0.2)
    print(status)
    command('quit')
    sys.exit(0 if status == 'completed' else 1)


if __name__ == '__main__':
    main()
