from sqlalchemy import text

def run(conn, uid):
    return conn.execute(text("SELECT * FROM users WHERE id=:id"), {"id": uid})
