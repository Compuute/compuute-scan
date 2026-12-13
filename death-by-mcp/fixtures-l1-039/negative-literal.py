# Fixture: inline code is a fixed literal, not attacker-controlled
import subprocess, sys

def python_version():
    return subprocess.run([sys.executable, '-c', 'import sys; print(sys.version)'], capture_output=True).stdout
