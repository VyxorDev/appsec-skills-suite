import subprocess
def status():
    return subprocess.run(['git', 'status', '--short'])
