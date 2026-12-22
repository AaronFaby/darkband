"""Exercise the real recovery prompt without putting the key in argv or test output."""
import os
import pty
import select
import subprocess
import sys
import termios

node, path, backup_id = sys.argv[1:]
key = sys.stdin.buffer.read()
master, slave = pty.openpty()
with subprocess.Popen([node, 'cli/darkband.ts', 'backup', 'verify', '--from', path],
                      stdin=slave, stderr=slave, stdout=slave) as child:
    output = b''
    try:
        while b'Recovery key (hidden): ' not in output:
            assert select.select([master], [], [], 10)[0], 'Missing recovery prompt'
            output += os.read(master, 4096)
        assert not termios.tcgetattr(slave)[3] & termios.ECHO
        os.write(master, key + b'\r')
        assert child.wait(timeout=10) == 0
        while select.select([master], [], [], 0)[0]:
            output += os.read(master, 4096)
        assert key not in output
        assert b'Verified backup ' + backup_id.encode() in output
        assert termios.tcgetattr(slave)[3] & termios.ECHO
    finally:
        child.kill()
