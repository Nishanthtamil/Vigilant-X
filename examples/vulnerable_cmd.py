import os
import sys

def run_command(command):
    # Vulnerable to command injection
    os.system(command)

if __name__ == "__main__":
    if len(sys.argv) > 1:
        cmd = sys.argv[1]
        run_command("ls " + cmd)
