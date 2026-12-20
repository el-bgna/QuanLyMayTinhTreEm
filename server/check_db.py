import sqlite3
conn = sqlite3.connect("ogk_server.db")
cur = conn.cursor()
tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
print("Tables:", tables)
for t in tables:
    print("---", t, "---")
    for row in cur.execute(f"SELECT * FROM {t} LIMIT 20").fetchall():
        print(row)
