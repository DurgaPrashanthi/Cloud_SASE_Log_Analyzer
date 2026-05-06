from flask import Flask, render_template, request, redirect, url_for
import sqlite3
import csv
import io
from datetime import datetime

DB_NAME = "sase.db"

app = Flask(__name__)


# ---------- DATABASE HELPERS ----------

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()

    # Policies table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS policies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            severity TEXT CHECK(severity IN ('low','medium','high','critical')) NOT NULL
        );
    """)

    # Logs table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            src_ip TEXT,
            dest_ip TEXT,
            app TEXT,
            action TEXT,
            severity TEXT,
            timestamp TEXT
        );
    """)

    conn.commit()
    conn.close()


def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


# ---------- ROUTES ----------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/policies", methods=["GET", "POST"])
def policies():
    conn = get_db_connection()
    cur = conn.cursor()

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        severity = request.form.get("severity", "medium")

        if name:
            cur.execute(
                "INSERT INTO policies (name, description, severity) VALUES (?, ?, ?)",
                (name, description, severity)
            )
            conn.commit()

        conn.close()
        return redirect(url_for("policies"))

    cur.execute("SELECT * FROM policies ORDER BY id DESC")
    all_policies = cur.fetchall()
    conn.close()
    return render_template("policies.html", policies=all_policies)


@app.route("/logs", methods=["GET", "POST"])
def logs():
    conn = get_db_connection()
    cur = conn.cursor()

    if request.method == "POST":
        file = request.files.get("logfile")
        if file and file.filename:
            stream = io.StringIO(file.stream.read().decode("utf-8"))
            reader = csv.DictReader(stream)
            for row in reader:
                cur.execute(
                    "INSERT INTO logs (src_ip, dest_ip, app, action, severity, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        row.get("src_ip"),
                        row.get("dest_ip"),
                        row.get("app"),
                        row.get("action"),
                        row.get("severity"),
                        row.get("timestamp") or datetime.utcnow().isoformat()
                    )
                )
            conn.commit()

        conn.close()
        return redirect(url_for("logs"))

    cur.execute("SELECT * FROM logs ORDER BY id DESC LIMIT 100")
    all_logs = cur.fetchall()
    conn.close()
    return render_template("logs.html", logs=all_logs)


@app.route("/alerts")
def alerts():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT * FROM logs
        WHERE severity IN ('high', 'critical')
           OR LOWER(action) = 'blocked'
        ORDER BY id DESC
        LIMIT 100
    """)
    alert_logs = cur.fetchall()
    conn.close()
    return render_template("alerts.html", alerts=alert_logs)


@app.route("/health")
def health():
    return "OK - app is running"


# ---------- ENTRY POINT ----------

if __name__ == "__main__":
    init_db()
    app.run(debug=False, host="127.0.0.1", port=8000)
