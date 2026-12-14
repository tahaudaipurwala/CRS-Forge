import sqlite3
import subprocess

def run_lookup(user_id: str, host: str) -> None:
    conn = sqlite3.connect(':memory:')
    conn.execute(f'SELECT * FROM users WHERE id = {user_id}')
    subprocess.run(f'ping -c 1 {host}', shell=True)
