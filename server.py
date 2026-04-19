"""
NetGhost | Flask API Server
Serves the web dashboard and handles scan requests.
"""

import asyncio
import threading
import json
import os
import re
import sys
import time
import sqlite3
from datetime import datetime
from flask import Flask, request, jsonify, send_from_directory, send_file

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from modules.recon_engine import run_netghost

app = Flask(__name__, static_folder="../frontend")
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "database", "netghost.db")
CONFIG_PATH = os.path.join(BASE_DIR, "config", "config.json")

active_scans = {}


# ── Helpers ───────────────────────────────────────────────────────────────────

def convert_sets(obj):
    """Recursively convert any set to list so Flask jsonify can serialize it."""
    if isinstance(obj, set):
        return list(obj)
    if isinstance(obj, dict):
        return {k: convert_sets(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [convert_sets(i) for i in obj]
    return obj


# ── Database ──────────────────────────────────────────────────────────────────

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            target TEXT NOT NULL,
            started_at TEXT,
            completed_at TEXT,
            exposure_level TEXT,
            exposure_score INTEGER,
            subdomain_count INTEGER,
            misconfiguration_count INTEGER,
            result_json TEXT
        )
    """)
    conn.commit()
    conn.close()


def save_scan_db(scan_id, target, result):
    try:
        conn = sqlite3.connect(DB_PATH)
        exposure = result.get("exposure_score", {})
        ct = result.get("ct_mining", {})
        dns = result.get("dns", {})
        conn.execute("""
            INSERT OR REPLACE INTO scans
            (id, target, started_at, completed_at, exposure_level, exposure_score,
             subdomain_count, misconfiguration_count, result_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id, target,
            result.get("meta", {}).get("scan_start"),
            result.get("meta", {}).get("scan_end"),
            exposure.get("level"),
            exposure.get("score"),
            len(ct.get("subdomains", [])),
            len(dns.get("misconfigurations", [])),
            json.dumps(convert_sets(result), default=str)
        ))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[DB] Save error: {e}")


def load_history_db(limit=30):
    try:
        conn = sqlite3.connect(DB_PATH)
        rows = conn.execute("""
            SELECT id, target, started_at, completed_at,
                   exposure_level, exposure_score, subdomain_count, misconfiguration_count
            FROM scans ORDER BY started_at DESC LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [
            {"id": r[0], "target": r[1], "started_at": r[2], "completed_at": r[3],
             "exposure_level": r[4], "exposure_score": r[5],
             "subdomain_count": r[6], "misconfiguration_count": r[7]}
            for r in rows
        ]
    except Exception:
        return []


def load_config():
    try:
        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH) as f:
                return json.load(f)
    except Exception:
        pass
    return {}


# ── Scan runner ───────────────────────────────────────────────────────────────

def run_scan_thread(scan_id, target):
    active_scans[scan_id]["status"] = "running"
    try:
        config = load_config()
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        result = loop.run_until_complete(run_netghost(target, config))
        loop.close()
        active_scans[scan_id].update({
            "status": "complete",
            "progress": 100,
            "result": convert_sets(result)   # ← sanitise before storing in memory
        })
        save_scan_db(scan_id, target, result)
    except Exception as e:
        active_scans[scan_id].update({"status": "error", "error": str(e)})


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return send_from_directory("../frontend", "index.html")

@app.route("/api/scan", methods=["POST"])
def start_scan():
    data = request.json or {}
    target = data.get("target", "").strip().lower()
    authorized = data.get("authorized", False)
    if not target:
        return jsonify({"error": "Target domain is required"}), 400
    if not authorized:
        return jsonify({"error": "Authorization must be confirmed"}), 403
    if not re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$", target):
        return jsonify({"error": "Invalid domain format"}), 400

    scan_id = f"ng_{int(time.time()*1000)}"
    active_scans[scan_id] = {
        "id": scan_id, "target": target,
        "status": "queued", "progress": 0,
        "started": datetime.now().isoformat()
    }
    threading.Thread(target=run_scan_thread, args=(scan_id, target), daemon=True).start()
    return jsonify({"scan_id": scan_id})

@app.route("/api/scan/<scan_id>")
def get_scan(scan_id):
    scan = active_scans.get(scan_id)
    if not scan:
        try:
            conn = sqlite3.connect(DB_PATH)
            row = conn.execute("SELECT result_json FROM scans WHERE id=?", (scan_id,)).fetchone()
            conn.close()
            if row:
                result = json.loads(row[0])
                return jsonify({"status": "complete", "progress": 100, "result": result})
        except Exception:
            pass
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(convert_sets(scan))   # ← THE FIX: sanitise before jsonify

@app.route("/api/history")
def get_history():
    return jsonify(load_history_db())

@app.route("/api/history/<scan_id>")
def get_history_detail(scan_id):
    try:
        conn = sqlite3.connect(DB_PATH)
        row = conn.execute("SELECT result_json FROM scans WHERE id=?", (scan_id,)).fetchone()
        conn.close()
        if row:
            return jsonify(json.loads(row[0]))
    except Exception:
        pass
    return jsonify({"error": "Not found"}), 404

@app.route("/api/config", methods=["GET", "POST"])
def handle_config():
    if request.method == "GET":
        cfg = load_config()
        if cfg.get("shodan_api_key"):
            cfg["shodan_api_key"] = cfg["shodan_api_key"][:6] + "..."
        return jsonify(cfg)
    else:
        data = request.json or {}
        os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
        existing = load_config()
        existing.update(data)
        with open(CONFIG_PATH, "w") as f:
            json.dump(existing, f, indent=2)
        return jsonify({"status": "saved"})

@app.route("/api/report/<scan_id>")
def download_report(scan_id):
    try:
        conn = sqlite3.connect(DB_PATH)
        row = conn.execute("SELECT result_json FROM scans WHERE id=?", (scan_id,)).fetchone()
        conn.close()
        if not row:
            return jsonify({"error": "Scan not found"}), 404
        result = json.loads(row[0])

        sys.path.insert(0, os.path.join(BASE_DIR, "modules"))
        from report_generator import generate_pdf
        path = generate_pdf(result)
        return send_file(path, mimetype="application/pdf", as_attachment=True,
                         download_name=f"netghost_{result['meta']['target']}.pdf")
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    init_db()
    print("\n" + "="*60)
    print("  NetGhost | Passive Network Reconnaissance Framework")
    print("  http://127.0.0.1:7777")
    print("  PASSIVE ONLY — No packets sent to target systems.")
    print("  Authorized targets only.")
    print("="*60 + "\n")
    app.run(host="127.0.0.1", port=7777, debug=False)
