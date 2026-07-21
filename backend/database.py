import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "siem.db")

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            log_type TEXT NOT NULL,
            threat_level TEXT NOT NULL CHECK(threat_level IN ('High','Medium','Low')),
            description TEXT NOT NULL,
            raw_log TEXT NOT NULL,
            country TEXT DEFAULT '',
            country_code TEXT DEFAULT ''
        )
    """)
    # Add columns if missing (migration)
    try:
        conn.execute("ALTER TABLE alerts ADD COLUMN country TEXT DEFAULT ''")
    except:
        pass
    try:
        conn.execute("ALTER TABLE alerts ADD COLUMN country_code TEXT DEFAULT ''")
    except:
        pass
    conn.commit()
    conn.close()
