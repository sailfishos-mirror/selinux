"""Check that the level of a sandbox stays reserved while the sandbox runs.

sandbox without -l picks a random pair of categories and reserves it with a
socket, so that no other sandbox of the user gets the same pair. Only sandbox
itself held the socket: when it was killed, seunshare and the sandbox went
on, and the next sandbox could be given their level.
"""
import errno
import importlib.machinery
import importlib.util
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

# What takes the place of seunshare: it notes its level and what it was
# handed besides the standard descriptors, and runs until it is killed.
STAND_IN = """#!%s
import os, stat, sys, time

kinds = []
for name in os.listdir("/proc/self/fd"):
    try:
        mode = os.fstat(int(name)).st_mode
    except OSError:
        continue    # the descriptor of the listing
    if int(name) > 2:
        kinds.append("socket" if stat.S_ISSOCK(mode) else "pipe" if stat.S_ISFIFO(mode) else "other")
level = sys.argv[sys.argv.index("-Z") + 1].split(":", 3)[3]
homedir = sys.argv[sys.argv.index("-h") + 1]
with open(%r + ".new", "w") as f:
    f.write("%%d\\n%%s\\n%%s\\n%%s\\n" %% (os.getpid(), level, ",".join(sorted(kinds)), homedir))
os.rename(%r + ".new", %r)
time.sleep(300)
"""

# sandbox is killed while a process of its sandbox runs
KILLED = """
import os, signal, subprocess, sys
sys.dont_write_bytecode = True
sys.path.insert(0, %r)
import test_reservation
sandbox = test_reservation.load_sandbox()
sock = sandbox.reserve(sys.argv[1])
held = sandbox.hold_reservation(sock)
p = subprocess.Popen(["sleep", "300"], pass_fds=(held,), stdout=subprocess.DEVNULL)
print(p.pid, flush=True)
os.kill(os.getpid(), signal.SIGKILL)
""" % HERE


def load_sandbox():
    try:
        import sepolicy  # noqa: F401
    except ImportError:
        # sandbox imports it for the names of the sandbox types, which
        # nothing here asks for, and it needs setools, which may be missing
        sys.modules["sepolicy"] = types.ModuleType("sepolicy")
    path = os.path.join(HERE, "..", "sandbox")
    loader = importlib.machinery.SourceFileLoader("sandbox_script", path)
    spec = importlib.util.spec_from_loader("sandbox_script", loader)
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    loader.exec_module(module)
    return module


class ReservationTests(unittest.TestCase):
    def setUp(self):
        self.sandbox = load_sandbox()
        # not a level: no sandbox of the user is kept from one by the test
        self.level = "test-reservation-%d" % os.getpid()

    def reserved(self, level=None):
        try:
            self.sandbox.reserve(level or self.level).close()
        except OSError as e:
            self.assertEqual(e.errno, errno.EADDRINUSE)
            return True
        return False

    def freed(self, level=None):
        "Whether the level gets free: the process that holds it takes a moment to end"
        deadline = time.time() + 10
        while self.reserved(level):
            if time.time() > deadline:
                return False
            time.sleep(0.05)
        return True

    def kill(self, pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def test_held_for_the_sandbox(self):
        "Verify that the level is reserved for as long as a process has the descriptor"
        sock = self.sandbox.reserve(self.level)
        held = self.sandbox.hold_reservation(sock)
        first = subprocess.Popen(["sleep", "300"], pass_fds=(held,))
        self.addCleanup(first.wait)
        self.addCleanup(first.kill)
        # a process that the first one has left behind
        second = subprocess.Popen(["sleep", "300"], pass_fds=(held,))
        self.addCleanup(second.wait)
        self.addCleanup(second.kill)
        os.close(held)
        sock.close()
        self.assertTrue(self.reserved())
        first.kill()
        first.wait()
        time.sleep(0.3)
        self.assertTrue(self.reserved())
        second.kill()
        second.wait()
        self.assertTrue(self.freed())

    def test_freed_without_sandbox(self):
        "Verify that the level is free once sandbox is gone if nothing was started"
        sock = self.sandbox.reserve(self.level)
        held = self.sandbox.hold_reservation(sock)
        self.assertTrue(self.reserved())
        os.close(held)
        # sandbox itself still has it
        time.sleep(0.3)
        self.assertTrue(self.reserved())
        sock.close()
        self.assertTrue(self.freed())

    def test_sandbox_killed(self):
        "Verify that the level stays reserved when sandbox is killed, and nothing else is kept"
        p = subprocess.Popen([sys.executable, "-c", KILLED, self.level],
                             stdout=subprocess.PIPE, text=True)
        # Its output ends with it: what holds the level does not keep the
        # pipe open.
        output = p.communicate(timeout=30)[0]
        pid = int(output)
        self.addCleanup(self.kill, pid)
        self.assertEqual(p.returncode, -signal.SIGKILL)
        self.assertTrue(self.reserved())
        self.kill(pid)
        self.assertTrue(self.freed())

    def test_seunshare_gets_the_pipe(self):
        "Verify that sandbox -M hands seunshare what keeps its level reserved, and not the socket"
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        log = os.path.join(directory, "log")
        stand_in = os.path.join(directory, "seunshare")
        with open(stand_in, "w") as f:
            f.write(STAND_IN % (sys.executable, log, log, log))
        os.chmod(stand_in, 0o755)

        def read_log():
            try:
                with open(log) as f:
                    return f.read().splitlines()
            except FileNotFoundError:
                return []

        pid = os.fork()
        if pid == 0:
            status = 1
            try:
                os.setpgid(0, 0)
                sandbox = load_sandbox()
                sandbox.SEUNSHARE = stand_in
                sys.argv = ["sandbox", "-M", "/bin/true"]
                sandbox.setup_sighandlers()
                status = sandbox.Sandbox().main()
            except BaseException as e:
                sys.stderr.write("%r\n" % e)
            finally:
                os._exit(status)
        self.addCleanup(self.kill, pid)
        deadline = time.time() + 30
        while not read_log():
            if os.waitpid(pid, os.WNOHANG)[0]:
                self.skipTest("sandbox -M does not work here")
            self.assertLess(time.time(), deadline)
            time.sleep(0.05)
        seunshare, level, kinds, homedir = read_log()
        self.addCleanup(self.kill, int(seunshare))
        # sandbox is killed below and leaves its directories
        if os.path.dirname(homedir).startswith("/tmp/.sandbox_"):
            self.addCleanup(shutil.rmtree, os.path.dirname(homedir), True)
        self.assertEqual(kinds, "pipe")
        self.assertTrue(self.reserved(level))
        # sandbox is killed, and the sandbox goes on
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        time.sleep(0.3)
        self.assertTrue(self.reserved(level))
        self.kill(int(seunshare))
        self.assertTrue(self.freed(level))


if __name__ == "__main__":
    unittest.main()
