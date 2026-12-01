# UNSAFE on purpose: the self-test checks that Semgrep reports it. Never imported, never run.
import subprocess


def list_folder(user_input):
    return subprocess.call("ls " + user_input, shell=True)
