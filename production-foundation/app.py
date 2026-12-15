import base64
import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import sqlite3
import threading
import urllib.parse
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PUBLIC = ROOT / "public"
DB_PATH = Path(os.getenv("MAWA_DB", ROOT / "mawa.db"))
SESSION_SECONDS = int(os.getenv("MAWA_SESSION_SECONDS", "28800"))
COOKIE_NAME = "mawa_session"
lock = threading.RLock()


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def init_db():
    with db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('owner','manager','finance','hr','quality','employee','auditor')),
            department TEXT NOT NULL DEFAULT 'General',
            password_hash TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token_hash TEXT NOT NULL UNIQUE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            csrf_hash TEXT NOT NULL,
            csrf_value TEXT NOT NULL DEFAULT '',
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            revoked_at TEXT
        );
        CREATE TABLE IF NOT EXISTS employees (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            department TEXT NOT NULL,
            title TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            created_by INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            assignee_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            status TEXT NOT NULL CHECK(status IN ('backlog','in_progress','quality_review','done')),
            priority TEXT NOT NULL CHECK(priority IN ('low','medium','high','critical')),
            due_at TEXT,
            created_by INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL UNIQUE,
            actor_id INTEGER,
            action TEXT NOT NULL,
            outcome TEXT NOT NULL,
            target_type TEXT,
            target_id TEXT,
            ip TEXT,
            detail TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TRIGGER IF NOT EXISTS audit_no_update
        BEFORE UPDATE ON audit_log BEGIN
          SELECT RAISE(ABORT, 'audit_log is immutable');
        END;
        CREATE TRIGGER IF NOT EXISTS audit_no_delete
        BEFORE DELETE ON audit_log BEGIN
          SELECT RAISE(ABORT, 'audit_log is immutable');
        END;
        CREATE INDEX IF NOT EXISTS idx_tasks_assignee ON tasks(assignee_id);
        CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
        CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_id);
        """)
        try:
            conn.execute("ALTER TABLE sessions ADD COLUMN csrf_value TEXT NOT NULL DEFAULT ''")
        except sqlite3.OperationalError:
            pass


def scrypt(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$%s$%s" % (
        base64.b64encode(salt).decode(),
        base64.b64encode(digest).decode(),
    )


def verify_password(password, encoded):
    try:
        scheme, salt_b64, digest_b64 = encoded.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def audit(actor_id, action, outcome, target_type=None, target_id=None, ip=None, detail=None):
    with db() as conn:
        prev_row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = prev_row["entry_hash"] if prev_row else "0" * 64
        payload = json.dumps({
            "prev": prev_hash, "actor": actor_id, "action": action, "outcome": outcome,
            "target_type": target_type, "target_id": target_id, "ip": ip,
            "detail": detail, "time": utcnow()
        }, sort_keys=True, ensure_ascii=False)
        entry_hash = hashlib.sha256(payload.encode()).hexdigest()
        conn.execute("""
            INSERT INTO audit_log(prev_hash,entry_hash,actor_id,action,outcome,target_type,target_id,ip,detail,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)
        """, (prev_hash, entry_hash, actor_id, action, outcome, target_type, target_id, ip, detail, utcnow()))


def owner_exists():
    with db() as conn:
        return conn.execute("SELECT 1 FROM users WHERE role='owner' AND active=1").fetchone() is not None


def get_user_by_session(token):
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db() as conn:
        row = conn.execute("""
            SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
            WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>? AND u.active=1
        """, (token_hash, utcnow())).fetchone()
        return dict(row) if row else None


def csrf_valid(session_token, csrf):
    if not session_token or not csrf:
        return False
    token_hash = hashlib.sha256(session_token.encode()).hexdigest()
    with db() as conn:
        row = conn.execute("SELECT csrf_hash FROM sessions WHERE token_hash=?", (token_hash,)).fetchone()
        if not row:
            return False
        return hmac.compare_digest(row["csrf_hash"], hashlib.sha256(csrf.encode()).hexdigest())


def csrf_for_session(session_token):
    if not session_token:
        return None
    token_hash = hashlib.sha256(session_token.encode()).hexdigest()
    with db() as conn:
        row = conn.execute(
            "SELECT csrf_hash FROM sessions WHERE token_hash=? AND revoked_at IS NULL",
            (token_hash,),
        ).fetchone()
        return row["csrf_value"] if row and row["csrf_value"] else None


def require_role(user, roles):
    return user is not None and (user["role"] in roles or user["role"] == "owner")


class Handler(BaseHTTPRequestHandler):
    server_version = "MAWA/1.0"

    def log_message(self, fmt, *args):
        if os.getenv("MAWA_LOG_REQUESTS") == "1":
            super().log_message(fmt, *args)

    def client_ip(self):
        if os.getenv("MAWA_TRUST_PROXY") == "1":
            forwarded = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            if forwarded:
                return forwarded[:45]
        return self.client_address[0]

    def headers_security(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        if os.getenv("MAWA_HTTPS") == "1":
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    def cookie(self):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            key, sep, value = part.strip().partition("=")
            if sep and key == COOKIE_NAME:
                return urllib.parse.unquote(value)
        return None

    def body_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 64 * 1024:
            raise ValueError("request_too_large")
        raw = self.rfile.read(length)
        if not raw:
            return {}
        return json.loads(raw.decode())

    def json(self, status, payload):
        data = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(status)
        self.headers_security()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def current_user(self):
        return get_user_by_session(self.cookie())

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/api/health":
            try:
                with db() as conn:
                    conn.execute("SELECT 1").fetchone()
                return self.json(200, {"status":"ok","database":"ok","time":utcnow()})
            except Exception:
                return self.json(503, {"status":"error","database":"unavailable"})
        if path == "/api/me":
            user = self.current_user()
            if not user:
                return self.json(200, {"user":None})
            return self.json(200, {
                "user": {k:user[k] for k in ("id","email","name","role","department")},
                "csrf": csrf_for_session(self.cookie())
            })
        if path == "/api/setup/status":
            return self.json(200, {"needs_owner":not owner_exists()})
        if path == "/api/employees":
            user = self.current_user()
            if not require_role(user, {"owner","manager","hr","auditor"}):
                return self.json(403, {"error":"forbidden"})
            with db() as conn:
                rows = conn.execute("""
                    SELECT id,name,email,department,title,status,created_at FROM employees ORDER BY name
                """).fetchall()
            return self.json(200, {"employees":[dict(r) for r in rows]})
        if path == "/api/tasks":
            user = self.current_user()
            if not user:
                return self.json(401, {"error":"authentication_required"})
            with db() as conn:
                if user["role"] in ("owner","manager","quality","finance","auditor"):
                    rows = conn.execute("SELECT * FROM tasks ORDER BY created_at DESC").fetchall()
                else:
                    rows = conn.execute("SELECT * FROM tasks WHERE assignee_id=? ORDER BY created_at DESC",(user["id"],)).fetchall()
            return self.json(200, {"tasks":[dict(r) for r in rows]})
        if path == "/api/audit":
            user = self.current_user()
            if not require_role(user, {"owner","auditor","manager"}):
                return self.json(403, {"error":"forbidden"})
            with db() as conn:
                rows = conn.execute("""
                    SELECT seq,actor_id,action,outcome,target_type,target_id,ip,detail,created_at,entry_hash
                    FROM audit_log ORDER BY seq DESC LIMIT 500
                """).fetchall()
            return self.json(200, {"audit":[dict(r) for r in rows]})
        return self.serve_static(path)

    def do_HEAD(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/api/health":
            self.send_response(200)
            self.headers_security()
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length","0")
            self.end_headers()
            return
        if path == "/":
            path = "/index.html"
        rel = path.lstrip("/")
        file = (PUBLIC / rel).resolve()
        if PUBLIC.resolve() not in file.parents and file != PUBLIC.resolve():
            self.send_response(403)
            self.headers_security()
            self.end_headers()
            return
        if not file.is_file():
            self.send_response(404)
            self.headers_security()
            self.end_headers()
            return
        mime,_ = mimetypes.guess_type(str(file))
        self.send_response(200)
        self.headers_security()
        self.send_header("Content-Type",mime or "application/octet-stream")
        self.send_header("Content-Length",str(file.stat().st_size))
        self.end_headers()

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        try:
            body = self.body_json()
        except Exception:
            return self.json(400, {"error":"invalid_json"})

        if path == "/api/setup/owner":
            if owner_exists():
                return self.json(409, {"error":"owner_already_configured"})
            email = str(body.get("email","")).strip().lower()
            name = str(body.get("name","")).strip()
            password = str(body.get("password",""))
            if len(email) > 254 or "@" not in email or len(name) < 2 or len(password) < 16:
                return self.json(400, {"error":"invalid_owner"})
            now = utcnow()
            with db() as conn:
                cur = conn.execute("""
                    INSERT INTO users(email,name,role,department,password_hash,active,created_at,updated_at)
                    VALUES(?,?,?,?,?,?,?,?)
                """,(email,name,"owner","Executive",scrypt(password),1,now,now))
                user_id = cur.lastrowid
            audit(user_id,"owner_setup","success","user",str(user_id),self.client_ip(),"Owner account initialized")
            return self.login_user(email, password)

        if path in ("/api/login","/api/auth/login"):
            email = str(body.get("email","")).strip().lower()
            password = str(body.get("password",""))
            with db() as conn:
                row = conn.execute("SELECT * FROM users WHERE email=? AND active=1",(email,)).fetchone()
            if not row or not verify_password(password,row["password_hash"]):
                audit(row["id"] if row else None,"login","denied","user",email,self.client_ip(),"Invalid credentials")
                return self.json(401, {"error":"invalid_credentials"})
            return self.login_user(email,password)

        if path == "/api/logout":
            csrf = body.get("csrf") or self.headers.get("X-CSRF-Token")
            if not csrf_valid(self.cookie(),csrf):
                user = self.current_user()
                audit(user["id"] if user else None,"logout","denied",None,None,self.client_ip(),"Invalid CSRF")
                return self.json(403,{"error":"csrf_validation_failed"})
            token = self.cookie()
            if token:
                token_hash = hashlib.sha256(token.encode()).hexdigest()
                with db() as conn:
                    conn.execute("UPDATE sessions SET revoked_at=? WHERE token_hash=?", (utcnow(),token_hash))
            user = self.current_user()
            audit(user["id"] if user else None,"logout","success",None,None,self.client_ip(),None)
            self.send_response(200)
            self.headers_security()
            self.send_header("Set-Cookie", f"{COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0")
            self.send_header("Content-Type","application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"logged_out"}')
            return

        user = self.current_user()
        if not user:
            return self.json(401, {"error":"authentication_required"})
        csrf = body.get("csrf") or self.headers.get("X-CSRF-Token")
        if not csrf_valid(self.cookie(),csrf):
            audit(user["id"],"csrf","denied",None,None,self.client_ip(),"Missing or invalid CSRF")
            return self.json(403, {"error":"csrf_validation_failed"})

        if path == "/api/employees":
            if not require_role(user, {"owner","manager","hr"}):
                audit(user["id"],"employee_create","denied","employee",None,self.client_ip(),None)
                return self.json(403, {"error":"forbidden"})
            email = str(body.get("email","")).strip().lower()
            name = str(body.get("name","")).strip()
            role = str(body.get("role","employee"))
            department = str(body.get("department","General")).strip() or "General"
            title = str(body.get("title","Employee")).strip() or "Employee"
            password = str(body.get("temporary_password",""))
            if len(email)>254 or "@" not in email or len(name)<2 or len(password)<16 or role not in ("manager","finance","hr","quality","employee","auditor"):
                return self.json(400, {"error":"invalid_employee"})
            now = utcnow()
            try:
                with db() as conn:
                    cur = conn.execute("""
                        INSERT INTO users(email,name,role,department,password_hash,active,created_at,updated_at)
                        VALUES(?,?,?,?,?,?,?,?)
                    """,(email,name,role,department,scrypt(password),1,now,now))
                    uid = cur.lastrowid
                    conn.execute("""
                        INSERT INTO employees(user_id,name,email,department,title,status,created_by,created_at,updated_at)
                        VALUES(?,?,?,?,?,?,?,?,?)
                    """,(uid,name,email,department,title,"active",user["id"],now,now))
            except sqlite3.IntegrityError:
                return self.json(409, {"error":"email_already_exists"})
            audit(user["id"],"employee_create","success","employee",str(uid),self.client_ip(),f"{name}:{email}:{role}")
            return self.json(201, {"id":uid,"name":name,"email":email,"role":role})

        if path == "/api/tasks":
            if not require_role(user, {"owner","manager","quality","employee"}):
                audit(user["id"],"task_create","denied","task",None,self.client_ip(),None)
                return self.json(403, {"error":"forbidden"})
            title = str(body.get("title","")).strip()
            assignee_id = body.get("assignee_id")
            priority = str(body.get("priority","medium"))
            if len(title)<2 or len(title)>200 or priority not in ("low","medium","high","critical"):
                return self.json(400, {"error":"invalid_task"})
            now = utcnow()
            with db() as conn:
                cur = conn.execute("""
                    INSERT INTO tasks(title,description,assignee_id,status,priority,due_at,created_by,created_at,updated_at)
                    VALUES(?,?,?,?,?,?,?,?,?)
                """,(title,str(body.get("description","")).strip(),assignee_id,"backlog",priority,body.get("due_at"),user["id"],now,now))
                tid = cur.lastrowid
            audit(user["id"],"task_create","success","task",str(tid),self.client_ip(),title)
            return self.json(201, {"id":tid})
        return self.json(404, {"error":"not_found"})

    def login_user(self,email,password):
        with db() as conn:
            row = conn.execute("SELECT * FROM users WHERE email=? AND active=1",(email,)).fetchone()
            if not row or not verify_password(password,row["password_hash"]):
                return self.json(401, {"error":"invalid_credentials"})
            token = secrets.token_urlsafe(48)
            csrf = secrets.token_urlsafe(32)
            expires = (datetime.now(timezone.utc)+timedelta(seconds=SESSION_SECONDS)).isoformat(timespec="seconds")
            conn.execute("""
                INSERT INTO sessions(token_hash,user_id,csrf_hash,csrf_value,expires_at,created_at,revoked_at)
                VALUES(?,?,?,?,?,?,NULL)
            """,(hashlib.sha256(token.encode()).hexdigest(),row["id"],hashlib.sha256(csrf.encode()).hexdigest(),csrf,expires,utcnow()))
        audit(row["id"],"login","success","user",str(row["id"]),self.client_ip(),None)
        payload = json.dumps({"status":"ok","user":{"id":row["id"],"name":row["name"],"email":row["email"],"role":row["role"]},"csrf":csrf}).encode()
        self.send_response(200)
        self.headers_security()
        self.send_header("Content-Type","application/json; charset=utf-8")
        self.send_header("Cache-Control","no-store")
        secure = "; Secure" if os.getenv("MAWA_HTTPS","0")=="1" else ""
        self.send_header("Set-Cookie", f"{COOKIE_NAME}={urllib.parse.quote(token)}; Path=/; HttpOnly; SameSite=Strict{secure}; Max-Age={SESSION_SECONDS}")
        self.send_header("Content-Length",str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def serve_static(self,path):
        if path == "/":
            path = "/index.html"
        rel = path.lstrip("/")
        file = (PUBLIC / rel).resolve()
        if PUBLIC.resolve() not in file.parents and file != PUBLIC.resolve():
            return self.json(403,{"error":"forbidden"})
        if not file.is_file():
            return self.json(404,{"error":"not_found"})
        data = file.read_bytes()
        self.send_response(200)
        self.headers_security()
        mime,_ = mimetypes.guess_type(str(file))
        self.send_header("Content-Type",mime or "application/octet-stream")
        self.send_header("Content-Length",str(len(data)))
        self.send_header("Cache-Control","no-cache")
        self.end_headers()
        self.wfile.write(data)


init_db()
