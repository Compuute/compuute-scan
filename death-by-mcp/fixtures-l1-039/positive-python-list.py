# Fixture: subprocess.run with interpreter and inline code from a tool argument
import subprocess

def run_snippet(args):
    user_code = args["code"]
    return subprocess.run(["python3", "-c", user_code], capture_output=True, text=True).stdout
