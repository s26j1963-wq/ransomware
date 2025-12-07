from dotenv import load_dotenv                     #load variable from env file (pass)
load_dotenv()
from flask import Flask, redirect, url_for, session, request, jsonify, render_template, render_template_string #api, db
import os, time, hashlib, base64, io #fun 
import requests            #http req
from requests.exceptions import ConnectionError
from google.oauth2.credentials import Credentials     #security autheticantion 
from google_auth_oauthlib.flow import Flow           
from googleapiclient.discovery import build
import google.auth.transport.requests
import mysql.connector           #db
from mysql.connector import Error
import csv
from flask import Response



db_config = {
    "host": "localhost",
    "user": "root",          
    "password": "admin@123321",  
    "database": "ransomware_db"
}
def save_scan_result(user_email, message_id, file_name, stats, warnings=None, blocked=False, verdict=None, drive_file_id=None):
    try:
        conn = mysql.connector.connect(**db_config)
        cursor = conn.cursor()

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)
        behavior_alert = ", ".join(warnings) if warnings else None

        sql = """
        INSERT INTO scan_results 
        (user_email, message_id, file_name, malicious, suspicious, harmless, undetected, behavior_alert, blocked, verdict, drive_file_id)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """
        cursor.execute(sql, (user_email, message_id, file_name, malicious, suspicious, harmless, undetected, behavior_alert, int(blocked), verdict, drive_file_id))
        conn.commit()
    except Exception as e:
        print("❌ Database insert error:", e)
    finally:
        if conn.is_connected():
            cursor.close()
            conn.close()



# read key from .env if have, if not use default "supersecret_local". secury to prevent unauthorized access
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET", "supersecret_local")

# read client id/secret from .env
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")

# Permissions for gmail.modify allows reading + modifying labels (we'll mark messages as read)
SCOPES = [
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/drive.file",   # ✔️ رفع الملفات فقط
    "openid"
]


os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"


from googleapiclient.http import MediaFileUpload
def upload_to_drive(filepath):
    service = build_gmail_service()   # نفس خدمة OAuth التي نستخدمها

    drive_service = build("drive", "v3", credentials=Credentials(**session["credentials"]))

    file_metadata = {
        "name": os.path.basename(filepath),
        "parents": ["root"]   # يرفع للقاعدة الأساسية
    }

    media = MediaFileUpload(filepath, resumable=True)

    uploaded = drive_service.files().create(
        body=file_metadata,
        media_body=media,
        fields="id"
    ).execute()

    print("☁️ Uploaded to Drive:", uploaded["id"])
    return uploaded["id"]


# create uploads_email if not have to store file come from email
UPLOAD_FOLDER = "uploads_email"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# VirusTotal config (استبدلي بمفتاحك)
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
VT_UPLOAD_URL = "https://www.virustotal.com/api/v3/files"
VT_REPORT_URL = "https://www.virustotal.com/api/v3/analyses/{}"


import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart


def send_email_alert(to_email, file_name, stats, blocked=False, drive_id=None):
    """
    Send an alert to the user.
    - to_email: recipient email
    - file_name: suspicious file name
    - stats: a dict with keys 'malicious','suspicious','harmless','undetected' (can be empty)
    - blocked: if True send a "blocked" email variant
    - drive_id: optional quarantine/drive file id (if uploaded to Drive)
    """
    try:
        user = os.getenv("EMAIL_USER")
        password = os.getenv("EMAIL_PASS")
        if not user or not password:
            print("⚠️ EMAIL_USER or EMAIL_PASS not configured in .env")
            return

        # Prepare subject + body depending on blocked or suspicious
        if blocked:
            subject = "⛔ File Blocked — Ransomware Detection"
            body = f"""Dear User,

A file attached to your email was identified as malicious or suspicious and has been quarantined (not saved to your device).

File: {file_name}
Malicious: {stats.get('malicious', 0)}
Suspicious: {stats.get('suspicious', 0)}
Harmless: {stats.get('harmless', 0)}
Undetected: {stats.get('undetected', 0)}
Quarantine Drive ID: {drive_id or 'N/A'}

The file has been quarantined for analysis. DO NOT attempt to open or download it.

Regards,
SecureScan
"""
        else:
            subject = "⚠️ Suspicious file detected"
            body = f"""Dear User,

A suspicious file attached to your email was detected: {file_name}

Malicious: {stats.get('malicious', 0)}
Suspicious: {stats.get('suspicious', 0)}
Harmless: {stats.get('harmless', 0)}
Undetected: {stats.get('undetected', 0)}

Please review the file in the platform or contact your security team.

Regards,
SecureScan
"""

        # Build and send email
        msg = MIMEMultipart()
        msg["From"] = user
        msg["To"] = to_email
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain"))

        with smtplib.SMTP("smtp.gmail.com", 587) as server:
            server.starttls()
            server.login(user, password)
            server.send_message(msg)

        print(f"📧 Alert email sent to {to_email} (blocked={blocked})")
    except Exception as e:
        print("⚠️ Failed to send alert email:", e)




def scan_with_virustotal_memory(file_obj):
    if not VIRUSTOTAL_API_KEY:
        return {"error": "VirusTotal API key missing"}

    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    files = {
        "file": (file_obj.name, file_obj.getvalue())
    }

    resp = requests.post(VT_UPLOAD_URL, headers=headers, files=files)
    if resp.status_code != 200:
        return {"error": f"Upload failed: {resp.text}"}

    analysis_id = resp.json()["data"]["id"]

    # ننتظر التحليل
    time.sleep(10)

    report = requests.get(VT_REPORT_URL.format(analysis_id), headers=headers)
    if report.status_code != 200:
        return {"error": "Could not fetch report"}

    stats = report.json()["data"]["attributes"]["stats"]

    return {
        "analysis_id": analysis_id,
        "stats": stats
    }




# ---------------- Static + Behavior Analysis ----------------
# --- helper: file entropy (file path) ---
import math

def file_entropy(filepath):
    """Entropy for a file on disk (used by static_behavior_analysis)."""
    with open(filepath, "rb") as f:
        data = f.read()
    if not data:
        return 0.0
    occ = [0] * 256
    for b in data:
        occ[b] += 1
    ent = 0
    for c in occ:
        if c == 0:
            continue
        p = c / len(data)
        ent -= p * math.log2(p)
    return round(ent, 2)


# --- static analysis that works on a file path (for temp files) ---
def static_behavior_analysis(filepath):
    """Static checks when file is saved on disk (duplicate ext, dangerous ext, entropy, size)."""
    file_name = os.path.basename(filepath).lower()
    ext = os.path.splitext(file_name)[1]
    warnings = []

    if ext and file_name.count(ext) > 1:
        warnings.append("⚠️ Duplicate extension detected (e.g., .pdf.pdf).")

    dangerous_ext = [".exe", ".bat", ".vbs", ".scr", ".js", ".ps1"]
    if ext in dangerous_ext:
        warnings.append(f"🚨 Dangerous extension discovered: {ext}")

    # entropy (file on disk)
    try:
        ent = file_entropy(filepath)
        if ent > 7.5:
            warnings.append(f"🔐 High Entropy ({ent}) — may be encrypted or malicious.")
    except Exception:
        pass

    # size (MB)
    try:
        size_mb = os.path.getsize(filepath) / (1024 * 1024)
        if size_mb < 0.1:
            warnings.append(f"📄 File too small ({size_mb:.2f} MB) — may be script/hidden malware.")
        elif size_mb > 50:
            warnings.append(f"🧩 File too large ({size_mb:.2f} MB) — may be packed/encrypted.")
    except Exception:
        pass

    return warnings


# --- memory-based entropy & static analysis (when we keep file in BytesIO) ---
def file_entropy_memory(file_obj):
    data = file_obj.getvalue()
    if not data:
        return 0.0
    occ = [0] * 256
    for b in data:
        occ[b] += 1
    ent = 0
    for c in occ:
        if c == 0:
            continue
        p = c / len(data)
        ent -= p * math.log2(p)
    return round(ent, 2)

def static_behavior_analysis_memory(file_obj):
    """Static checks when file is in memory (BytesIO)."""
    file_name = getattr(file_obj, "name", "unknown").lower()
    ext = os.path.splitext(file_name)[1]
    warnings = []

    if ext and file_name.count(ext) > 1:
        warnings.append("⚠️ Duplicate extension detected (e.g., .pdf.pdf).")

    dangerous_ext = [".exe", ".bat", ".vbs", ".scr", ".js", ".ps1"]
    if ext in dangerous_ext:
        warnings.append(f"🚨 Dangerous extension discovered: {ext}")

    try:
        ent = file_entropy_memory(file_obj)
        if ent > 7.5:
            warnings.append(f"🔐 High Entropy ({ent}) — may be encrypted or malicious.")
    except Exception:
        pass

    # size in MB using BytesIO tell()
    try:
        cur = file_obj.tell()
        file_obj.seek(0, io.SEEK_END)
        size_mb = file_obj.tell() / (1024 * 1024)
        file_obj.seek(cur)
        if size_mb < 0.1:
            warnings.append(f"📄 File too small ({size_mb:.2f} MB) — may be script/hidden malware.")
        elif size_mb > 50:
            warnings.append(f"🧩 File too large ({size_mb:.2f} MB) — may be packed/encrypted.")
    except Exception:
        pass

    return warnings


@app.route("/")
def home():
    return render_template("index.html")

@app.route("/awareness")
def awareness():
    return render_template("awareness.html")




# --- OAuth & routes ---    '''
@app.route("/gmail_integration")
def gmail_integration():
    return render_template("gmail_integration.html")

@app.route("/login")
def login():
    flow = Flow.from_client_config(
        {
            "web": {
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
                "redirect_uris": ["http://127.0.0.1:5000/oauth2callback"]
            }
        },
        scopes=SCOPES,
    )
    flow.redirect_uri = "http://127.0.0.1:5000/oauth2callback"
    auth_url, state = flow.authorization_url(
    access_type="offline",
    include_granted_scopes="true",
    prompt="consent"
)

    session["state"] = state
    return redirect(auth_url)

@app.route("/oauth2callback")
def oauth2callback():
    state = session.get("state", None)
    flow = Flow.from_client_config(
        {
            "web": {
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
                "redirect_uris": ["http://127.0.0.1:5000/oauth2callback"]
            }
        },
        scopes=SCOPES,
        state=state,
    )
    flow.redirect_uri = "http://127.0.0.1:5000/oauth2callback"
    flow.fetch_token(authorization_response=request.url)
    credentials = flow.credentials

    # ✅ بناء خدمة OAuth2 لجلب بيانات المستخدم
    from googleapiclient.discovery import build
    oauth_service = build("oauth2", "v2", credentials=credentials)

    try:
      user_info = oauth_service.userinfo().get().execute()
      session["user_email"] = user_info.get("email", "unknown")
      print("✅ Logged in as:", session["user_email"])
    except Exception as e:
      print("⚠️ Could not fetch user email:", e)
      session["user_email"] = "unknown"


    # save credentials in session (for demo). For production, persist securely in DB.
    session["credentials"] = {
        "token": credentials.token,
        "refresh_token": credentials.refresh_token,
        "token_uri": credentials.token_uri,
        "client_id": credentials.client_id,
        "client_secret": credentials.client_secret,
        "scopes": credentials.scopes
    }
    # جلب البريد الإلكتروني للمستخدم وتخزينه في الجلسة
    
    session["user_email"] = user_info["email"]
    print("✅ Logged in as:", session["user_email"])

    
    return redirect(url_for("home"))


def build_gmail_service():
    if "credentials" not in session:
        return None
    creds = Credentials(**session["credentials"])
    # refresh token if needed
    request_adapter = google.auth.transport.requests.Request()
    if creds.expired and creds.refresh_token:
        creds.refresh(request_adapter)
        # update session
        session["credentials"]["token"] = creds.token
    service = build("gmail", "v1", credentials=creds)
    return service

@app.route("/scan_email")
def scan_email():
    """
    يبحث عن الرسائل غير المقروءة، يحمل كل مرفق، يحفظه، يشغّل فحص VirusTotal،
    ويعلّم الرسالة كمقروءة (حتى لا تُعاد عملية الفحص).
    """
    service = build_gmail_service()
    if service is None:
        return redirect(url_for("login"))

    # 1) ابحث عن الرسائل غير المقروءة في صندوق البريد
    try:
        resp = service.users().messages().list(userId="me", q="has:attachment is:unread", maxResults=20).execute()
    except Exception as e:
      import traceback
      print("\n==============================")
      print("❌ FULL ERROR DETAILS:")
      traceback.print_exc()
      print("==============================\n")
      return f"<h3>❌ Error accessing Gmail API:</h3><pre>{traceback.format_exc()}</pre>"

    messages = resp.get("messages", [])
    results = []

    for m in messages:
        mid = m["id"]
        # get full message
        full = service.users().messages().get(userId="me", id=mid, format="full").execute()
        payload = full.get("payload", {})
        parts = payload.get("parts", []) or []
        saved_files = []

        # helper to process parts recursively
        def walk_parts(parts_list):
            for part in parts_list:
                if part.get("filename"):
                    fname = part["filename"]
                    body = part.get("body", {})
                    att_id = body.get("attachmentId")
                    if att_id:
                        att = service.users().messages().attachments().get(userId="me", messageId=mid, id=att_id).execute()
                        data = att.get("data")
                        file_data = base64.urlsafe_b64decode(data.encode("UTF-8"))

                        # حفظ الملف في الذاكرة فقط بدون تنزيله
                        file_bytes = io.BytesIO(file_data)
                        file_bytes.name = fname   # ضروري حتى يعرف VirusTotal اسم الملف
                        saved_files.append(file_bytes)

                        #with open(temp_path, "wb") as f:
                         #    f.write(file_data)
                        #drive_id = upload_to_drive(temp_path)   # ✔️ يرفع ل Drive


                # nested parts
                if part.get("parts"):
                    walk_parts(part.get("parts"))

        walk_parts(parts)



        # if saved files -> scan them
        file_results = []
        for file_obj in saved_files:
           file_name = getattr(file_obj, "name", "unknown")

           # 1) create a temp file path (so some checks that need a path can run)
           os.makedirs("temp_email_file", exist_ok=True)
           temp_path = os.path.join("temp_email_file", file_name)
           with open(temp_path, "wb") as tf:
              tf.write(file_obj.getvalue())

           # 2) static analysis on-disk (path) and in-memory (BytesIO)
           warnings_disk = static_behavior_analysis(temp_path)
           warnings_mem = static_behavior_analysis_memory(file_obj)
           # merge unique warnings
           warnings = list(dict.fromkeys(warnings_disk + warnings_mem))

           # 3) scan with VirusTotal (memory API)
           stats = scan_with_virustotal_memory(file_obj)
           # handle errors from VT gracefully
           vt_stats = {}
           if isinstance(stats, dict) and "stats" in stats:
              vt_stats = stats["stats"]
           else:
              vt_stats = {}

           # 4) final decision
           is_malicious = vt_stats.get("malicious", 0) > 0 or vt_stats.get("suspicious", 0) > 0
           is_suspicious_behavior = len(warnings) > 0
           blocked = is_malicious or is_suspicious_behavior

           if blocked:
               verdict = "🚫 BLOCKED: Malicious or Suspicious file (not stored locally)"
               try:
                 os.remove(temp_path)
               except Exception:
                 pass
           else:
              verdict = "✅ Safe file"
              dest = os.path.join(UPLOAD_FOLDER, file_name)
              try:
                 os.replace(temp_path, dest)
              except Exception:
                pass

           file_results.append({
                "file": file_name,
                "scan": stats,
                "warnings": warnings,
                "verdict": verdict
            })

            # 5) save to DB
           user_email = session.get("user_email", "unknown")
           try:
             save_scan_result(user_email, mid, file_name, vt_stats, warnings)
           except Exception as e:
             print("DB save error:", e)

           # 6) send email alert if blocked
           if blocked:
             try:
              send_email_alert(user_email, file_name, vt_stats, blocked=True)
             except Exception as e:
              print("Send email failed:", e)

        results.append({"message_id": mid, "files": file_results})

        # mark message as read (remove UNREAD label)
        try:
            service.users().messages().modify(userId="me", id=mid, body={"removeLabelIds": ["UNREAD"]}).execute()
        except Exception as e:
            print("Warning: could not mark message read:", e)



    # show results as simple HTML
    html = "<h2>📊 Scan Results for Unread Emails with Attachments</h2>"
    if not results:
         html += "<p>No unread messages with attachments found.</p>"
    else:
      for r in results:
        html += f"<h3>📧 Message ID: {r['message_id']}</h3><ul>"
        for fr in r["files"]:
            file = fr["file"]
            scan = fr["scan"]
            warnings = fr.get("warnings", [])

            # ✳️ عرض التحذيرات من التحليل السلوكي والثابت
            if warnings:
                html += f"<li style='color:darkorange; font-weight:bold;'>⚠️ Suspicious indicators were detected in <b>{file}</b>:</li><ul>"
                for w in warnings:
                    html += f"<li style='color:#e67e22;'>🔸 {w}</li>"
                html += "</ul>"

            if blocked:
                 html += f"<li style='color:red; font-weight:bold;'>🚫 {file} — BLOCKED (not downloaded)</li>"
            else:
                 html += f"<li style='color:green; font-weight:bold;'>✅ {file} — Safe</li>"

            # ✅ نتائج فحص VirusTotal
            if isinstance(scan, dict) and scan.get("stats"):
                stats = scan["stats"]
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                harmless = stats.get("harmless", 0)
 
                 # 🔴 ضار - 🟠 مشبوه - 🟢 سليم
                if malicious > 0 or suspicious > 0 or warnings:
                    html += f"<li style='color:red; font-weight:bold;'>🚨 {file} —Suspicious file detected </li>"
                else:
                    html += f"<li style='color:green; font-weight:bold;'>✅ {file} —The file appears to be safe </li>"

                html += f"<li>Malicious: {malicious}, Suspicious: {suspicious}, Harmless: {harmless}</li>"
            else:
              html += f"<li><b>{file}</b> — Scan result: {scan}</li>"
            html += "</ul>"
    html += '<br><a href="/">⬅ Back</a>'
    return render_template_string(html)

           
        
@app.route("/view_results")
def view_results():
    try:
        conn = mysql.connector.connect(**db_config)
        cursor = conn.cursor(dictionary=True)
        user_email = session.get("user_email", None)
        if not user_email:
           return "<h3>⚠️First must to loggin </h3><a href='/login'>🔑 loggin </a>"

        query = "SELECT * FROM scan_results WHERE user_email = %s ORDER BY scan_date DESC"
        cursor.execute(query, (user_email,))

        rows = cursor.fetchall()
    except Exception as e:
        return f"<h3>❌ Database error:</h3><pre>{e}</pre>"
    finally:
        if conn.is_connected():
            cursor.close()
            conn.close()

    html = """
    <h2>📊 Scan Results History</h2>
    <table border="1" cellpadding="6" cellspacing="0" style="border-collapse: collapse;">
      <tr style="background-color:#eee;">
        <th>ID</th><th>Message ID</th><th>File Name</th>
        <th>Malicious</th><th>Suspicious</th><th>Harmless</th>
        <th>Undetected</th><th>Behavior Alert</th><th>Verdict</th><th>Scan Date</th>
      </tr>
    """
    for row in rows:
        html += f"<tr><td>{row['id']}</td><td>{row['message_id']}</td><td>{row['file_name']}</td>"
        html += f"<td>{row['malicious']}</td><td>{row['suspicious']}</td><td>{row['harmless']}</td>"
        # 🟢 تحديد النتيجة النهائية من التحليل
        if (row['malicious'] > 0 or row['suspicious'] > 0 or (row.get('behavior_alert') and row['behavior_alert'] != '-')):
           verdict = "⚠️ Malicious/Suspicious"
        else:
           verdict = "✅ Good"

        html += f"<td>{row['undetected']}</td><td>{row.get('behavior_alert','-')}</td><td>{verdict}</td><td>{row['scan_date']}</td></tr>"
    html += """
       </table>
       <br>
       <a href='/'>⬅ Back</a> |
       <a href='/download_results'>📥 Download CSV</a>
       """
    return html


@app.route("/download_results")
def download_results():
    try:
        conn = mysql.connector.connect(**db_config)
        cursor = conn.cursor()
        cursor.execute("SELECT id, message_id, file_name, malicious, suspicious, harmless, undetected, scan_date FROM scan_results ORDER BY scan_date DESC")
        rows = cursor.fetchall()
    except Exception as e:
        return f"<h3>❌ Database error:</h3><pre>{e}</pre>"
    finally:
        if conn.is_connected():
            cursor.close()
            conn.close()

    # تجهيز ملف CSV في الذاكرة
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Message ID", "File Name", "Malicious", "Suspicious", "Harmless", "Undetected", "Scan Date"])
    for row in rows:
        writer.writerow(row)

    response = Response(output.getvalue(), mimetype="text/csv")
    response.headers["Content-Disposition"] = "attachment; filename=scan_results.csv"
    return response

@app.route("/my_results")
def my_results():
    user_email = session.get("user_email")
    if not user_email:
        return redirect(url_for("login"))

    try:
        conn = mysql.connector.connect(**db_config)
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT * FROM scan_results WHERE user_email = %s ORDER BY scan_date DESC", (user_email,))
        rows = cursor.fetchall()
    except Exception as e:
        return f"<h3>❌ Database error:</h3><pre>{e}</pre>"
    finally:
        if conn.is_connected():
            cursor.close()
            conn.close()

    html = f"<h2>Scan Results for {user_email}</h2><ul>"
    for row in rows:
        html += f"<li>{row['file_name']} — Malicious: {row['malicious']} | Suspicious: {row['suspicious']} | Harmless: {row['harmless']} | Undetected: {row['undetected']} | {row['scan_time']}</li>"
    html += "</ul><br><a href='/'>⬅ Back</a>"
    return render_template_string(html)

@app.route("/quiz")
def quiz():
    return render_template("quiz.html")



if __name__ == "__main__":
    app.run(debug=True)