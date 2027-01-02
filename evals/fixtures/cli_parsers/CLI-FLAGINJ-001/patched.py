import subprocess
def show_diff(user_ref):
    return subprocess.run(['git', 'diff', '--', user_ref])
