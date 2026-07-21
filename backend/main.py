from fastapi import FastAPI, UploadFile, File, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, PlainTextResponse
from typing import Optional
from database import init_db, get_connection
from detector import detect_threats
import os, csv, io

app = FastAPI(title="SIEM-Lite Log Threat Detector")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

STATIC_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "static")
os.makedirs(STATIC_DIR, exist_ok=True)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

@app.on_event("startup")
def startup():
    init_db()

@app.get("/")
def root():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))

@app.post("/api/upload-log")
async def upload_log(file: UploadFile = File(...)):
    content = (await file.read()).decode("utf-8", errors="ignore")
    alerts = detect_threats(content)
    conn = get_connection()
    inserted = 0
    for a in alerts:
        conn.execute(
            "INSERT INTO alerts (timestamp, source_ip, log_type, threat_level, description, raw_log, country, country_code) VALUES (?,?,?,?,?,?,?,?)",
            (a["timestamp"], a["source_ip"], a["log_type"], a["threat_level"], a["description"], a["raw_log"], a["country"], a["country_code"])
        )
        inserted += 1
    conn.commit()
    conn.close()
    return {"message": f"Processed {len(content.splitlines())} lines, detected {inserted} threats", "alerts_found": inserted}

@app.get("/api/alerts")
def get_alerts(threat_level: Optional[str] = Query(None)):
    conn = get_connection()
    if threat_level:
        rows = conn.execute("SELECT * FROM alerts WHERE threat_level = ? ORDER BY id DESC", (threat_level,)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]

@app.get("/api/alerts/export")
def export_csv(threat_level: Optional[str] = Query(None)):
    conn = get_connection()
    if threat_level:
        rows = conn.execute("SELECT * FROM alerts WHERE threat_level = ? ORDER BY id DESC", (threat_level,)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()
    conn.close()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID","Timestamp","Source IP","Log Type","Threat Level","Description","Raw Log","Country","Country Code"])
    for r in rows:
        writer.writerow([r["id"],r["timestamp"],r["source_ip"],r["log_type"],r["threat_level"],r["description"],r["raw_log"],r["country"],r["country_code"]])
    return PlainTextResponse(output.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=siem_alerts.csv"})

@app.get("/api/stats")
def get_stats():
    conn = get_connection()
    total_alerts = conn.execute("SELECT COUNT(*) as c FROM alerts").fetchone()["c"]
    high = conn.execute("SELECT COUNT(*) as c FROM alerts WHERE threat_level='High'").fetchone()["c"]
    medium = conn.execute("SELECT COUNT(*) as c FROM alerts WHERE threat_level='Medium'").fetchone()["c"]
    low = conn.execute("SELECT COUNT(*) as c FROM alerts WHERE threat_level='Low'").fetchone()["c"]
    top_ips = conn.execute(
        "SELECT source_ip, COUNT(*) as cnt FROM alerts GROUP BY source_ip ORDER BY cnt DESC LIMIT 5"
    ).fetchall()
    top_countries = conn.execute(
        "SELECT country, country_code, COUNT(*) as cnt FROM alerts WHERE country != '' GROUP BY country ORDER BY cnt DESC LIMIT 5"
    ).fetchall()
    conn.close()
    return {
        "total_alerts": total_alerts,
        "high": high,
        "medium": medium,
        "low": low,
        "top_ips": [{"ip": r["source_ip"], "count": r["cnt"]} for r in top_ips],
        "top_countries": [{"country": r["country"], "code": r["country_code"], "count": r["cnt"]} for r in top_countries]
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
