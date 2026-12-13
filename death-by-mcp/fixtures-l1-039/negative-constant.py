# Fixture: inline code is a module-level constant, not tool input
import subprocess, sys

PROBE = "import os; print(os.getpid())"

def pid():
    return subprocess.run([sys.executable, "-c", PROBE], capture_output=True).stdout
