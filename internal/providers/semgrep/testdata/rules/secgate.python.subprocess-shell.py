import subprocess

def run(name):
    # ruleid: secgate.python.subprocess-shell
    subprocess.run("ls " + name, shell=True)
    # ruleid: secgate.python.subprocess-shell
    subprocess.check_output(name, shell=True)
    # ok: secgate.python.subprocess-shell
    subprocess.run("ls -l", shell=True)
    # ok: secgate.python.subprocess-shell
    subprocess.run(["ls", name])
