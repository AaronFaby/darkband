"""Drive the onboarding CLI through a private terminal, including interrupted enrollment."""
import json
import os
import pty
import select
import signal
import subprocess
import sys
import time

steps = json.load(sys.stdin)
master, slave = pty.openpty()
with subprocess.Popen(sys.argv[1:], stdin=slave, stderr=slave, stdout=slave) as child:
    pending = b''
    deadline = time.monotonic() + 60
    try:
        while child.poll() is None or select.select([master], [], [], 0)[0]:
            if time.monotonic() >= deadline:
                raise TimeoutError("Wizard did not finish")
            if not select.select([master], [], [], 0.1)[0]:
                continue
            chunk = os.read(master, 8192)
            os.write(1, chunk)
            pending += chunk
            if steps and steps[0][0].encode() in pending:
                _, answer = steps.pop(0)
                pending = b''
                if answer is None:
                    child.send_signal(signal.SIGINT)
                else:
                    os.write(master, answer.encode() + b'\r')
        assert not steps, "Wizard stopped before the expected prompts"
        sys.exit(130 if child.returncode == -signal.SIGINT else child.returncode)
    finally:
        child.kill()
