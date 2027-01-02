from sqlalchemy import text

def run(conn, uid):
    return conn.execute(text(f"SELECT * FROM users WHERE id={uid}"))
