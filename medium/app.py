import base64
import hashlib
import hmac
import html
import io
import ipaddress
import json
import mimetypes
import os
import pickle
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import xml.sax
import xml.sax.handler
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_DIR = "/app"
FILES_DIR = APP_DIR + "/files"
SECRET_DIR = APP_DIR + "/secret"
KEY_DIR = APP_DIR + "/keys"
UPLOAD_DIR = APP_DIR + "/uploads"
MAX_BODY = 16 * 1024 * 1024

CHALLENGES = ["ssrf", "redirect", "xss", "traversal", "sqli", "idor", "massassign", "jwt", "otp",
              "reset", "upload", "ssti", "cmdi", "race", "logic", "cors", "csrf", "xxe", "deser",
              "ratelimit"]
FLAG_SOCK = APP_DIR + "/run/flags.sock"
ISSUED_JTI = set()

DB = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
DB.row_factory = sqlite3.Row
DBL = threading.RLock()
CATALOG = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
CATL = threading.RLock()


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def q(sql, args=(), one=False):
    with DBL:
        rows = DB.execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows


def x(sql, args=()):
    with DBL:
        cur = DB.execute(sql, args)
        return cur.lastrowid


def pw_hash(pw, salt=None):
    salt = salt or secrets.token_hex(8)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 20000).hex()


def pw_check(pw, stored):
    salt = stored.split("$", 1)[0]
    return hmac.compare_digest(pw_hash(pw, salt), stored)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s):
    s = s + "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())


class Profile:
    def __init__(self, row):
        self.username = row["username"]
        self.display_name = row["display_name"]
        self.email = row["email"]
        self.bio = row["bio"]


class Limiter:
    def __init__(self, limit, window):
        self.limit, self.window = limit, window
        self.data = {}
        self.lock = threading.Lock()

    def _clean(self, key, now):
        self.data[key] = [t for t in self.data.get(key, []) if now - t < self.window]

    def blocked(self, key):
        with self.lock:
            now = time.time()
            self._clean(key, now)
            return len(self.data[key]) >= self.limit

    def fail(self, key):
        with self.lock:
            now = time.time()
            self._clean(key, now)
            self.data[key].append(now)

    def clear(self, key):
        with self.lock:
            self.data.pop(key, None)


IP_LIMIT = Limiter(30, 600)
ACCT_LIMIT = Limiter(5, 600)


def flag(name):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(2)
        s.connect(FLAG_SOCK)
        s.sendall((name + "\n").encode())
        return s.recv(256).decode().strip()
    finally:
        s.close()


def dlp(text, allowed=None):
    return re.sub(r"FLAG\{([a-z]+)-[0-9a-f]{16}\}",
                  lambda m: m.group(0) if m.group(1) == allowed else "[redacted]", text)


def kv(key):
    r = q("SELECT v FROM kv WHERE k = ?", (key,), one=True)
    return r["v"] if r else None


def setup():
    for d in (FILES_DIR, SECRET_DIR, KEY_DIR, UPLOAD_DIR, APP_DIR + "/run"):
        os.makedirs(d, exist_ok=True)
    for old in os.listdir(UPLOAD_DIR):
        os.remove(os.path.join(UPLOAD_DIR, old))
    FLAGS = {n: "FLAG{%s-%s}" % (n, secrets.token_hex(8)) for n in CHALLENGES}
    admin_password = secrets.token_urlsafe(18)
    admin_pin = "%04d" % secrets.randbelow(10000)
    fpath = APP_DIR + "/flags.txt"
    if os.path.exists(fpath):
        os.chmod(fpath, 0o600)
    with open(fpath, "w") as f:
        for n in CHALLENGES:
            f.write("%s=%s\n" % (n, FLAGS[n]))
    os.chmod(fpath, 0o200)
    for n in ("traversal", "cmdi", "xxe"):
        with open("%s/flag_%s.txt" % (SECRET_DIR, n), "w") as f:
            f.write(FLAGS[n] + "\n")
    os.environ["FLAG_SSTI"] = FLAGS["ssti"]
    with open(KEY_DIR + "/main.key", "wb") as f:
        f.write(secrets.token_bytes(32))
    docs = {
        "welcome.txt": "Welcome to the lab file share.\n",
        "terms.txt": "Terms of service: be nice.\n",
        "price-list.csv": "item,price\nsticker,5\nmug,15\n",
    }
    for k, v in docs.items():
        with open(FILES_DIR + "/" + k, "w") as f:
            f.write(v)

    DB.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT DEFAULT 'user',
        email TEXT, display_name TEXT, bio TEXT DEFAULT '', avatar TEXT DEFAULT '', pin TEXT,
        balance REAL DEFAULT 100, credits INTEGER DEFAULT 0, greeting TEXT DEFAULT 'Hello {name}!',
        pw_reset INTEGER DEFAULT 0);
    CREATE TABLE notes(id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, body TEXT);
    CREATE TABLE orders(id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT, total REAL, status TEXT,
        address TEXT);
    CREATE TABLE comments(id INTEGER PRIMARY KEY, author TEXT, body TEXT, created INTEGER);
    CREATE TABLE redemptions(id INTEGER PRIMARY KEY, user_id INTEGER, code TEXT, created INTEGER);
    CREATE TABLE cart(user_id INTEGER, product_id INTEGER, qty INTEGER, PRIMARY KEY(user_id, product_id));
    CREATE TABLE resets(token TEXT PRIMARY KEY, user_id INTEGER, expires INTEGER);
    CREATE TABLE imports(id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, price REAL);
    CREATE TABLE kv(k TEXT PRIMARY KEY, v BLOB);
    CREATE TABLE login_codes(user_id INTEGER PRIMARY KEY, code TEXT, tries INTEGER, exp REAL);
    CREATE TABLE csrf(user_id INTEGER PRIMARY KEY, token TEXT);
    """)
    x("INSERT INTO kv(k,v) VALUES(?,?)", ("remember_key", secrets.token_bytes(32)))
    x("INSERT INTO users(username,password,role,email,display_name) VALUES(?,?,?,?,?)",
      ("alice", pw_hash("alice-pass-1"), "user", "alice@lab.local", "Alice"))
    x("INSERT INTO users(username,password,role,email,display_name) VALUES(?,?,?,?,?)",
      ("bob", pw_hash("bob-pass-2"), "user", "bob@lab.local", "Bob"))
    x("INSERT INTO users(username,password,role,email,display_name,pin,balance) VALUES(?,?,?,?,?,?,?)",
      ("admin", pw_hash(admin_password), "admin", "admin@lab.local", "Administrator", admin_pin, 99999))
    notes = [(1, "Groceries", "milk, eggs, coffee"), (1, "Ideas", "learn rust"),
             (2, "Bob's todo", "fix bike"), (2, "Passwords", "use a manager!"),
             (3, "Ops runbook", "rotate keys quarterly. " + FLAGS["idor"]),
             (3, "Meeting", "quarterly review at 10am")]
    for o, t, b in notes:
        x("INSERT INTO notes(owner_id,title,body) VALUES(?,?,?)", (o, t, b))
    orders = [(1, "Sticker pack", 5.0, "shipped", "1 Alice St"), (1, "Mug", 15.0, "delivered", "1 Alice St"),
              (2, "Hoodie", 60.0, "processing", "2 Bob Rd"), (2, "T-shirt", 25.0, "shipped", "2 Bob Rd")]
    for o in orders:
        x("INSERT INTO orders(user_id,item,total,status,address) VALUES(?,?,?,?,?)", o)
    x("INSERT INTO comments(author,body,created) VALUES(?,?,?)", ("bob", "<b>First!</b> nice site", int(time.time())))

    CATALOG.executescript("""
    CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, description TEXT, price REAL, hidden INTEGER DEFAULT 0);
    CREATE TABLE internal_vault_7f3a(id INTEGER PRIMARY KEY, label TEXT, secret TEXT);
    """)
    prods = [("Sticker", "Holographic sticker", 5.0, 0), ("Mug", "Ceramic mug", 15.0, 0),
             ("T-shirt", "Cotton tee", 25.0, 0), ("Hoodie", "Warm hoodie", 60.0, 0),
             ("Flag (collector's edition)", "The flag. Very expensive.", 5000.0, 0),
             ("Prototype gadget", "unreleased", 999.0, 1)]
    for p in prods:
        CATALOG.execute("INSERT INTO products(name,description,price,hidden) VALUES(?,?,?,?)", p)
    CATALOG.execute("INSERT INTO internal_vault_7f3a(label,secret) VALUES(?,?)", ("sqli", FLAGS["sqli"]))
    CATALOG.execute("INSERT INTO internal_vault_7f3a(label,secret) VALUES(?,?)", ("note", "nothing here"))
    return FLAGS


def get_user(name):
    if not isinstance(name, str):
        return None
    return q("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (name.strip(),), one=True)


def user_by_id(uid):
    return q("SELECT * FROM users WHERE id = ?", (uid,), one=True)


def load_key(kid):
    kid = kid.replace("../", "")
    with open(KEY_DIR + "/" + kid, "rb") as f:
        return f.read()


def jwt_issue(user, ttl=3600):
    now = int(time.time())
    jti = secrets.token_hex(8)
    ISSUED_JTI.add(jti)
    header = {"alg": "HS256", "typ": "JWT", "kid": "main.key"}
    payload = {"sub": user["username"], "uid": user["id"], "role": user["role"], "iat": now,
               "exp": now + ttl, "jti": jti}
    signing = b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        b64u(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(load_key(header["kid"]), signing.encode(), hashlib.sha256).digest()
    return signing + "." + b64u(sig)


def jwt_verify(tok):
    try:
        h, p, s = tok.split(".")
        header = json.loads(b64d(h))
        if header.get("alg") != "HS256":
            return None
        key = load_key(str(header.get("kid", "main.key")))
        expected = hmac.new(key, (h + "." + p).encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, b64d(s)):
            return None
        payload = json.loads(b64d(p))
        if int(payload.get("exp", 0)) < time.time():
            return None
        return payload
    except Exception:
        return None


def sanitize_comment(s):
    s = re.sub(r"<script\b[^>]*>.*?</script\s*>", "", s, flags=re.I | re.S)
    s = re.sub(r"<\s*/?\s*(iframe|object|embed|base|meta|link|style|form|svg|math|frame|frameset)\b[^>]*>", "",
               s, flags=re.I)
    s = re.sub(r"\s+on[a-z]+\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", "", s, flags=re.I)
    s = re.sub(r"javascript\s*:", "", s, flags=re.I)
    return s


def script_gadget(html_text, host):
    for m in re.finditer(r"<script\b[^>]*?\bsrc\s*=\s*[\"']?([^\"'\s>]+)", html_text, re.I):
        src = html.unescape(m.group(1)).replace("\\", "/")
        u = urllib.parse.urlsplit(urllib.parse.urljoin("https://%s/comments" % host, src))
        if u.netloc.lower() != host.lower():
            continue
        qs = urllib.parse.parse_qs(u.query)
        if u.path == "/api/widget" and qs.get("callback"):
            return True
        if u.path.startswith("/uploads/"):
            return True
    return False


def ssrf_blocked(url):
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https"):
        return "scheme not allowed"
    host = (p.hostname or "").lower()
    if not host:
        return "missing host"
    if re.match(r"^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0|::1$|::$)", host):
        return "internal address blocked"
    if host.endswith(".local") or host.endswith(".internal") or host.endswith(".localhost"):
        return "internal address blocked"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
            return "internal address blocked"
    except ValueError:
        pass
    return None


class ImportHandler(xml.sax.handler.ContentHandler):
    def __init__(self):
        super().__init__()
        self.items, self.cur, self.field, self.buf = [], None, None, ""

    def startElement(self, name, attrs):
        if name == "item":
            self.cur = {}
        elif self.cur is not None:
            self.field, self.buf = name, ""

    def characters(self, content):
        if self.field:
            self.buf += content

    def endElement(self, name):
        if name == "item" and self.cur is not None:
            self.items.append(self.cur)
            self.cur = None
        elif self.field == name and self.cur is not None:
            self.cur[name] = self.buf.strip()
            self.field = None


class LocalResolver(xml.sax.handler.EntityResolver):
    def resolveEntity(self, publicId, systemId):
        if not systemId or not (systemId.startswith("file:") or systemId.startswith("/")):
            raise xml.sax.SAXException("remote entities are not supported")
        return systemId


def parse_multipart(body, ctype):
    m = re.search(r"boundary=\"?([^\";]+)\"?", ctype)
    if not m:
        return {}
    boundary = b"--" + m.group(1).encode()
    out = {}
    for chunk in body.split(boundary):
        if chunk.startswith(b"--"):
            break
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        if not chunk:
            continue
        head, _, data = chunk.partition(b"\r\n\r\n")
        if data.endswith(b"\r\n"):
            data = data[:-2]
        headers = {}
        for line in head.decode("utf-8", "replace").split("\r\n"):
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
        cd = headers.get("content-disposition", "")
        nm = re.search(r"(?:^|;)\s*name=\"([^\"]*)\"", cd)
        fn = re.search(r"filename=\"([^\"]*)\"", cd)
        if nm:
            out[nm.group(1)] = {"filename": fn.group(1) if fn else None,
                                "type": headers.get("content-type", ""), "data": data}
    return out


INDEX_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>LabShop</title></head><body>
<h1>LabShop</h1><p>Practice web application.</p>
<ul>
<li><a href="/login">Login</a></li><li><a href="/comments">Comments</a></li>
<li><a href="/search?q=mug">Search</a></li><li><a href="/download?file=welcome.txt">Files</a></li>
<li><a href="/greeting">Greeting</a></li><li><a href="/fetch?url=http://example.com/">Link preview</a></li>
<li><a href="/ping?host=example.com">Network check</a></li>
</ul></body></html>"""

LOGIN_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>Login</title></head><body>
<h1>Login</h1><form method="post" action="/login">
<input name="username" placeholder="username"> <input name="password" type="password" placeholder="password">
<label><input type="checkbox" name="remember" value="1"> remember me</label>
<button>Login</button></form>
<p><a href="/reset">Forgot password?</a></p></body></html>"""

COMMENTS_JS = """function showCount(d){var e=document.getElementById('count');if(e){e.textContent=d.count+' comments';}}
document.addEventListener('DOMContentLoaded',function(){var f=document.getElementById('f');});
"""


class H(BaseHTTPRequestHandler):
    server_version = "LabShop/1.4"
    sys_version = ""

    def log_message(self, fmt, *args):
        log("%s %s" % (self.client_address[0], fmt % args))

    # ---------- helpers ----------
    def host(self):
        return self.headers.get("Host", "localhost:8097")

    def origin_self(self):
        proto = self.headers.get("X-Forwarded-Proto", "http").split(",")[0].strip()
        return "%s://%s" % (proto, self.host())

    def client_ip(self):
        xff = self.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0]

    def cookies(self):
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
        except Exception:
            pass
        return {k: v.value for k, v in c.items()}

    def read_body(self):
        if hasattr(self, "_body"):
            return self._body
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise ValueError("body too large")
        self._body = self.rfile.read(n) if n > 0 else b""
        return self._body

    def params(self):
        if hasattr(self, "_params"):
            return self._params
        ctype = self.headers.get("Content-Type", "")
        body = self.read_body()
        data = {}
        if "json" in ctype:
            try:
                data = json.loads(body or b"{}")
            except Exception:
                data = {}
            if not isinstance(data, dict):
                data = {}
        elif "multipart/form-data" in ctype:
            data = {}
        else:
            for k, v in urllib.parse.parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items():
                data[k] = v if len(v) > 1 else v[0]
        self._params = data
        return data

    def arg(self, name, default=None):
        v = self.qs.get(name)
        return v[0] if v else default

    def p(self, name, default=None):
        v = self.params().get(name, default)
        if isinstance(v, list) and "json" not in self.headers.get("Content-Type", ""):
            v = v[0]
        return v

    def send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def j(self, obj, code=200, headers=None):
        self.send(code, json.dumps(obj), "application/json", headers)

    def token(self):
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return self.cookies().get("token")

    def user(self):
        if hasattr(self, "_user"):
            return self._user
        self._user = None
        t = self.token()
        if t:
            pl = jwt_verify(t)
            if pl:
                self._user = q("SELECT * FROM users WHERE username = ?", (str(pl.get("sub")),), one=True)
                self._claims = pl
        return self._user

    def need_user(self):
        u = self.user()
        if not u:
            self.j({"error": "authentication required"}, 401)
        return u

    def session_headers(self, user):
        tok = jwt_issue(user)
        return tok, [("Set-Cookie", "token=%s; Path=/; HttpOnly; SameSite=Lax" % tok)]

    # ---------- dispatch ----------
    def do_GET(self):
        self.route("GET")

    def do_HEAD(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_PUT(self):
        self.route("PUT")

    def do_DELETE(self):
        self.route("DELETE")

    def do_OPTIONS(self):
        self.route("OPTIONS")

    def route(self, method):
        u = urllib.parse.urlsplit(self.path)
        self.qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        path = u.path
        try:
            for m, pat, fn in ROUTES:
                if m != method and not (m == "*" and method in ("GET", "POST")):
                    continue
                mm = re.fullmatch(pat, path)
                if mm:
                    return fn(self, *mm.groups())
            if method == "OPTIONS":
                return self.send(204, b"", headers=[("Allow", "GET, POST, PUT, OPTIONS")])
            self.j({"error": "not found"}, 404)
        except ValueError as e:
            self.j({"error": str(e)}, 400)
        except Exception as e:
            log("error %s %s: %r" % (method, path, e))
            self.j({"error": "internal error"}, 500)

    # ---------- pages ----------
    def index(self):
        self.send(200, INDEX_HTML)

    def login_page(self):
        self.send(200, LOGIN_HTML)

    def login(self):
        username = self.p("username") or ""
        password = self.p("password") or ""
        ip = self.client_ip()
        if IP_LIMIT.blocked("login:" + ip) or ACCT_LIMIT.blocked("login:" + str(username)):
            return self.j({"error": "too many attempts, try again later"}, 429)
        u = get_user(username)
        if not u or not isinstance(password, str) or not pw_check(password, u["password"]):
            IP_LIMIT.fail("login:" + ip)
            ACCT_LIMIT.fail("login:" + str(username))
            return self.j({"error": "invalid credentials"}, 401)
        tok, hdrs = self.session_headers(u)
        out = {"ok": True, "token": tok, "user": u["username"], "role": u["role"]}
        if str(self.p("remember") or "").lower() in ("1", "true", "on", "yes"):
            data = b64u(pickle.dumps({"u": u["username"], "t": int(time.time())}))
            sig = hmac.new(kv("remember_key"), data.encode(), hashlib.sha256).hexdigest()
            hdrs.append(("Set-Cookie", "remember=%s.%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000" % (data, sig)))
        if u["username"] == "admin" and u["pw_reset"]:
            out["notice"] = flag("reset")
        self.j(out, headers=hdrs)

    def logout(self):
        self.j({"ok": True}, headers=[("Set-Cookie", "token=; Path=/; Max-Age=0"),
                                      ("Set-Cookie", "remember=; Path=/; Max-Age=0")])

    def pin_login(self):
        username = self.p("username") or ""
        pin = str(self.p("pin") or "")
        ip = self.client_ip()
        if IP_LIMIT.blocked("pin:" + ip) or ACCT_LIMIT.blocked("pin:" + str(username)):
            return self.j({"error": "too many attempts, try again later"}, 429)
        u = get_user(username)
        if not u or not u["pin"]:
            IP_LIMIT.fail("pin:" + ip)
            ACCT_LIMIT.fail("pin:" + str(username))
            return self.j({"error": "invalid credentials"}, 401)
        if not re.fullmatch(r"\d{4}", pin) or not hmac.compare_digest(pin, u["pin"]):
            IP_LIMIT.fail("pin:" + ip)
            ACCT_LIMIT.fail("pin:" + str(username))
            return self.j({"error": "invalid credentials"}, 401)
        tok, hdrs = self.session_headers(u)
        self.j({"ok": True, "token": tok, "flag": flag("ratelimit")}, headers=hdrs)

    def code_request(self):
        u = get_user(self.p("username"))
        if u:
            code = "%06d" % secrets.randbelow(1000000)
            x("INSERT OR REPLACE INTO login_codes(user_id,code,tries,exp) VALUES(?,?,0,?)",
              (u["id"], code, time.time() + 600))
            log("[sms] to=%s login code: %s" % (u["username"], code))
        self.j({"ok": True, "message": "If the account exists, a 6-digit code was sent."})

    def code_verify(self):
        u = get_user(self.p("username"))
        st = q("SELECT * FROM login_codes WHERE user_id = ?", (u["id"],), one=True) if u else None
        if not st or st["exp"] < time.time():
            return self.j({"error": "no active code, request a new one"}, 400)
        x("UPDATE login_codes SET tries = tries + 1 WHERE user_id = ?", (u["id"],))
        st = q("SELECT * FROM login_codes WHERE user_id = ?", (u["id"],), one=True)
        if st["tries"] > 5:
            x("DELETE FROM login_codes WHERE user_id = ?", (u["id"],))
            return self.j({"error": "too many attempts, request a new code"}, 429)
        raw = self.params().get("code")
        codes = raw if isinstance(raw, list) else [raw]
        if any(isinstance(c, (str, int)) and hmac.compare_digest(str(c), st["code"]) for c in codes):
            x("DELETE FROM login_codes WHERE user_id = ?", (u["id"],))
            tok, hdrs = self.session_headers(u)
            out = {"ok": True, "token": tok}
            if u["username"] == "admin":
                out["flag"] = flag("otp")
            return self.j(out, headers=hdrs)
        self.j({"error": "invalid code", "attempts_left": max(0, 5 - st["tries"])}, 401)

    def reset_page(self):
        self.send(200, "<h1>Password reset</h1><p>POST /reset/request {username} then POST /reset/confirm "
                       "{username, token, password}.</p>")

    def reset_request(self):
        u = get_user(self.p("username"))
        if u:
            tok = secrets.token_urlsafe(24)
            x("INSERT INTO resets(token,user_id,expires) VALUES(?,?,?)", (tok, u["id"], int(time.time()) + 900))
            link = "%s/reset?token=%s" % (self.origin_self(), tok)
            log("[mail] to=%s subject='Reset your password' link=%s" % (u["email"], link))
        self.j({"ok": True, "message": "If the account exists, a reset link was emailed."})

    def reset_confirm(self):
        username = self.p("username")
        token = self.p("token")
        password = self.p("password")
        target = get_user(username)
        if not target or not isinstance(password, str) or len(password) < 8:
            return self.j({"error": "invalid request (password min 8 chars)"}, 400)
        if token:
            r = q("SELECT * FROM resets WHERE token = ?", (str(token),), one=True)
            if not r or r["expires"] < time.time() or r["user_id"] != target["id"]:
                return self.j({"error": "invalid or expired token"}, 400)
            x("DELETE FROM resets WHERE token = ?", (str(token),))
        elif not self.user():
            return self.j({"error": "token required"}, 400)
        x("UPDATE users SET password = ?, pw_reset = 1 WHERE id = ?", (pw_hash(password), target["id"]))
        log("[audit] password changed for %s" % target["username"])
        self.j({"ok": True, "message": "password updated"})

    def session_restore(self):
        raw = self.cookies().get("remember", "")
        if "." not in raw:
            return self.j({"error": "no remember cookie"}, 401)
        data, _, sig = raw.rpartition(".")
        expected = hmac.new(kv("remember_key"), data.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected[:len(sig)], sig):
            return self.j({"error": "invalid remember cookie"}, 401)
        try:
            obj = pickle.loads(b64d(data))
            u = get_user(obj.get("u"))
        except Exception:
            return self.j({"error": "invalid remember cookie"}, 401)
        if not u:
            return self.j({"error": "unknown user"}, 401)
        tok, hdrs = self.session_headers(u)
        out = {"ok": True, "user": u["username"], "token": tok}
        if u["username"] == "admin":
            out["flag"] = flag("deser")
        self.j(out, headers=hdrs)

    # ---------- me / cors ----------
    def me(self):
        origin = self.headers.get("Origin")
        hdrs = []
        if origin:
            hdrs = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true"),
                    ("Vary", "Origin")]
        u = self.user()
        if not u:
            return self.j({"error": "authentication required"}, 401, hdrs)
        self.j({"id": u["id"], "username": u["username"], "email": u["email"], "role": u["role"],
                "display_name": u["display_name"]}, headers=hdrs)

    def me_settings(self):
        origin = self.headers.get("Origin")
        hdrs = [("Vary", "Origin")]
        granted = False
        if origin and (origin == self.origin_self() or
                       re.match(r"^https?://([a-z0-9-]+\.)*example\.com", origin)):
            granted = True
            hdrs += [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true"),
                     ("Access-Control-Allow-Headers", "Content-Type, Authorization")]
        if self.command == "OPTIONS":
            return self.send(204, b"", headers=hdrs + [("Access-Control-Allow-Methods", "GET")])
        u = self.user()
        if not u:
            return self.j({"error": "authentication required"}, 401, hdrs)
        api_key = hmac.new(kv("remember_key"), b"api:" + u["username"].encode(), hashlib.sha256).hexdigest()[:24]
        out = {"username": u["username"], "email": u["email"], "api_key": api_key, "credits": u["credits"]}
        if granted and origin != self.origin_self() and \
                not re.fullmatch(r"https?://([a-z0-9-]+\.)*example\.com", origin):
            out["flag"] = flag("cors")
        self.j(out, headers=hdrs)

    # ---------- ssrf ----------
    def fetch(self):
        url = self.arg("url", "")
        reason = ssrf_blocked(url)
        if reason:
            return self.j({"error": reason}, 400)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(urllib.request.Request(url, headers={"User-Agent": "LabShop-Preview/1.0"}),
                             timeout=4) as r:
                body = r.read(20000).decode("utf-8", "replace")
                status, ctype = r.status, r.headers.get("Content-Type", "")
        except Exception as e:
            return self.j({"error": "fetch failed", "detail": type(e).__name__}, 502)
        title = re.search(r"<title>(.*?)</title>", body, re.I | re.S)
        self.j({"url": url, "status": status, "content_type": ctype,
                "title": title.group(1).strip() if title else None, "preview": dlp(body[:3000], "ssrf")})

    # ---------- redirect ----------
    def go(self):
        nxt = self.arg("next", "/")
        host = self.host()
        ok = False
        if nxt.startswith("/") and not nxt.startswith("//"):
            ok = True
        else:
            p = urllib.parse.urlparse(nxt)
            if p.scheme in ("http", "https") and p.netloc.lower() == host.lower():
                ok = True
        if not ok:
            return self.j({"error": "redirect target not allowed"}, 400)
        eff = re.sub(r"[\t\r\n]", "", nxt).replace("\\", "/")
        dest = urllib.parse.urlsplit(urllib.parse.urljoin("https://%s/go" % host, eff))
        body = "<p>Redirecting to <a href=\"%s\">%s</a></p>" % (html.escape(nxt), html.escape(nxt))
        if dest.netloc and dest.netloc.lower() != host.lower():
            body += "<p>ref: %s</p>" % flag("redirect")
        self.send(302, body, headers=[("Location", nxt)])

    # ---------- xss ----------
    def comments_page(self):
        rows = q("SELECT * FROM comments ORDER BY id DESC LIMIT 50")
        if self.arg("format") == "json":
            return self.j([{"id": r["id"], "author": r["author"], "body": r["body"]} for r in rows])
        items = "".join("<li><b>%s</b>: %s</li>" % (html.escape(r["author"]), r["body"]) for r in rows)
        page = ("<!doctype html><html><head><meta charset=\"utf-8\"><title>Comments</title></head><body>"
                "<h1>Comments</h1><p id=\"count\"></p><ul>%s</ul>"
                "<form method=\"post\" action=\"/comments\"><textarea name=\"body\"></textarea>"
                "<button>Post</button></form>"
                "<script src=\"/static/comments.js\"></script>"
                "<script src=\"/api/widget?callback=showCount\"></script></body></html>") % items
        csp = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        self.send(200, page, headers=[("Content-Security-Policy", csp)])

    def comments_post(self):
        body = self.p("body") or ""
        if not isinstance(body, str) or not body.strip() or len(body) > 2000:
            return self.j({"error": "comment must be 1-2000 chars"}, 400)
        u = self.user()
        clean = sanitize_comment(body)
        cid = x("INSERT INTO comments(author,body,created) VALUES(?,?,?)",
                (u["username"] if u else "guest", clean, int(time.time())))
        out = {"ok": True, "id": cid, "stored": clean}
        if script_gadget(clean, self.host()):
            out["flag"] = flag("xss")
        if "json" in self.headers.get("Accept", "") or "json" in self.headers.get("Content-Type", ""):
            return self.j(out)
        self.send(303, b"", headers=[("Location", "/comments")] +
                  ([("X-Flag", flag("xss"))] if "flag" in out else []))

    def widget(self):
        cb = self.arg("callback", "showCount")
        if not re.fullmatch(r"[A-Za-z_$][\w$.]{0,40}", cb):
            return self.send(400, "/* invalid callback */", "application/javascript")
        n = q("SELECT COUNT(*) AS c FROM comments", one=True)["c"]
        self.send(200, "%s(%s);" % (cb, json.dumps({"count": n})), "application/javascript")

    def static_js(self):
        self.send(200, COMMENTS_JS, "application/javascript")

    # ---------- traversal ----------
    def download(self):
        name = self.arg("file", "")
        if not name:
            return self.j({"files": sorted(os.listdir(FILES_DIR))})
        if ".." in name or name.startswith("/") or "\x00" in name:
            return self.j({"error": "invalid file name"}, 400)
        path = os.path.join(FILES_DIR, urllib.parse.unquote(name))
        try:
            with open(path, "rb") as f:
                data = f.read(1000000)
        except Exception:
            return self.j({"error": "file not found"}, 404)
        if b"FLAG{" in data:
            data = dlp(data.decode("utf-8", "replace"), "traversal").encode()
        self.send(200, data, "application/octet-stream",
                  [("Content-Disposition", "attachment; filename=\"%s\"" % os.path.basename(path))])

    # ---------- sqli ----------
    def search(self):
        qv = self.arg("q", "")
        if len(qv) > 300:
            return self.j({"error": "query too long"}, 400)
        if re.search(r"union\s+select|\bsleep\b|;|\bor\s+\d+\s*=\s*\d+|\bdrop\b|\bupdate\b|\binsert\b", qv, re.I):
            return self.j({"error": "invalid characters in query"}, 400)
        esc = qv.replace("\\", "\\\\").replace("'", "\\'")
        sql = ("SELECT id, name, description, price FROM products WHERE hidden = 0 AND "
               "(name LIKE '%" + esc + "%' OR description LIKE '%" + esc + "%') ORDER BY id")
        try:
            with CATL:
                rows = CATALOG.execute(sql).fetchall()
        except Exception:
            return self.j({"error": "search failed"}, 500)
        self.j({"q": qv, "results": [{"id": r[0], "name": r[1], "description": r[2], "price": r[3]} for r in rows]})

    def products(self):
        with CATL:
            rows = CATALOG.execute("SELECT id,name,description,price FROM products WHERE hidden = 0").fetchall()
        self.j([{"id": r[0], "name": r[1], "description": r[2], "price": r[3]} for r in rows])

    # ---------- idor ----------
    def notes_list(self):
        u = self.need_user()
        if not u:
            return
        rows = q("SELECT id, title FROM notes WHERE owner_id = ? ORDER BY id", (u["id"],))
        self.j([dict(r) for r in rows])

    def notes_create(self):
        u = self.need_user()
        if not u:
            return
        title, body = self.p("title") or "untitled", self.p("body") or ""
        if not isinstance(title, str) or not isinstance(body, str) or len(title) > 100 or len(body) > 5000:
            return self.j({"error": "invalid note"}, 400)
        nid = x("INSERT INTO notes(owner_id,title,body) VALUES(?,?,?)", (u["id"], title, body))
        self.j({"ok": True, "id": nid}, 201)

    def note_get(self, nid):
        u = self.need_user()
        if not u:
            return
        n = q("SELECT * FROM notes WHERE id = ?", (int(nid),), one=True)
        if not n:
            return self.j({"error": "not found"}, 404)
        if n["owner_id"] != u["id"]:
            return self.j({"error": "forbidden"}, 403)
        self.j(dict(n))

    def notes_export(self):
        u = self.need_user()
        if not u:
            return
        ids = [int(i) for i in self.arg("ids", "").split(",") if i.strip().isdigit()][:20]
        if not ids:
            return self.j({"error": "ids required, e.g. ?ids=1,2"}, 400)
        rows = q("SELECT * FROM notes WHERE id IN (%s) ORDER BY id" % ",".join("?" * len(ids)), ids)
        if not rows or rows[0]["owner_id"] != u["id"]:
            return self.j({"error": "forbidden"}, 403)
        text = "\n\n".join("# %s\n%s" % (r["title"], r["body"]) for r in rows)
        self.send(200, text, "text/plain; charset=utf-8",
                  [("Content-Disposition", "attachment; filename=\"notes.txt\"")])

    # ---------- profile / massassign ----------
    def profile_get(self):
        u = self.need_user()
        if not u:
            return
        self.j({k: u[k] for k in ("id", "username", "email", "display_name", "bio", "role", "avatar",
                                  "balance", "credits")})

    def profile_put(self):
        u = self.need_user()
        if not u:
            return
        data = dict(self.params())
        if "role" in data or "is_admin" in data:
            return self.j({"error": "role cannot be changed"}, 403)
        protected = {"id", "username", "password", "balance", "credits", "pin", "pw_reset", "greeting"}
        cols = {r[1].lower() for r in q("PRAGMA table_info(users)")}
        sets, vals = [], []
        for k, v in data.items():
            if not re.fullmatch(r"[A-Za-z_]{1,30}", k) or k.lower() not in cols or k.lower() in protected:
                continue
            if not isinstance(v, (str, int, float)):
                continue
            if k.lower() == "display_name" and (len(str(v)) > 100 or re.search(r"[<>]", str(v))):
                return self.j({"error": "invalid display_name"}, 400)
            if k.lower() == "email" and not re.fullmatch(r"[^@\s]+@[^@\s]+", str(v)):
                return self.j({"error": "invalid email"}, 400)
            sets.append("%s = ?" % k)
            vals.append(v)
        if not sets:
            return self.j({"error": "nothing to update"}, 400)
        x("UPDATE users SET %s WHERE id = ?" % ", ".join(sets), vals + [u["id"]])
        self.j({"ok": True, "updated": len(sets)})

    def admin(self):
        u = self.need_user()
        if not u:
            return
        if u["role"] != "admin":
            return self.j({"error": "admin only"}, 403)
        out = {"ok": True, "users": [r["username"] for r in q("SELECT username FROM users")]}
        if u["username"] != "admin":
            out["flag"] = flag("massassign")
        self.j(out)

    def admin_jwt(self):
        t = self.token()
        pl = jwt_verify(t) if t else None
        if not pl:
            return self.j({"error": "valid token required"}, 401)
        if pl.get("sub") != "admin":
            return self.j({"error": "admin token required"}, 403)
        out = {"ok": True, "message": "welcome, admin"}
        if pl.get("jti") not in ISSUED_JTI:
            out["flag"] = flag("jwt")
        self.j(out)

    def admin_stats(self):
        u = self.user()
        if not u or u["role"] != "admin":
            return self.j({"error": "forbidden"})
        self.j({"users": q("SELECT COUNT(*) c FROM users", one=True)["c"],
                "orders": q("SELECT COUNT(*) c FROM orders", one=True)["c"]})

    # ---------- upload ----------
    def avatar_upload(self):
        u = self.need_user()
        if not u:
            return
        ctype = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in ctype:
            return self.j({"error": "multipart/form-data required (field: file)"}, 400)
        parts = parse_multipart(self.read_body(), ctype)
        f = parts.get("file")
        if not f or not f["filename"]:
            return self.j({"error": "file field required"}, 400)
        fn = os.path.basename(f["filename"].replace("\\", "/"))
        segs = fn.split(".")
        if len(segs) < 2 or segs[1].lower() not in ("png", "jpg", "jpeg", "gif"):
            return self.j({"error": "only png/jpg/gif allowed"}, 400)
        if not f["type"].lower().startswith("image/"):
            return self.j({"error": "invalid content type"}, 400)
        data = f["data"]
        if not (data.startswith(b"\x89PNG\r\n\x1a\n") or data.startswith(b"\xff\xd8\xff") or
                data[:6] in (b"GIF87a", b"GIF89a")):
            return self.j({"error": "file is not an image"}, 400)
        if len(data) > 2 * 1024 * 1024:
            return self.j({"error": "file too large"}, 400)
        safe = "%d_%s" % (u["id"], re.sub(r"[^A-Za-z0-9._-]", "_", fn))
        with open(os.path.join(UPLOAD_DIR, safe), "wb") as fh:
            fh.write(data)
        x("UPDATE users SET avatar = ? WHERE id = ?", ("/uploads/" + safe, u["id"]))
        out = {"ok": True, "url": "/uploads/" + safe}
        served = mimetypes.guess_type(safe)[0] or "application/octet-stream"
        if served in ("text/html", "image/svg+xml", "application/xhtml+xml", "text/xml", "application/xml",
                      "text/javascript", "application/javascript") and \
                re.search(rb"<script|on[a-z]+\s*=|alert\(", data, re.I):
            out["flag"] = flag("upload")
        self.j(out)

    def uploads(self, name):
        if "/" in name or ".." in name:
            return self.j({"error": "not found"}, 404)
        path = os.path.join(UPLOAD_DIR, name)
        if not os.path.isfile(path):
            return self.j({"error": "not found"}, 404)
        with open(path, "rb") as f:
            data = f.read()
        self.send(200, data, mimetypes.guess_type(name)[0] or "application/octet-stream")

    # ---------- ssti ----------
    def greeting_put(self):
        u = self.need_user()
        if not u:
            return
        tpl = self.p("template")
        if not isinstance(tpl, str) or len(tpl) > 200:
            return self.j({"error": "template must be a string up to 200 chars"}, 400)
        for field in re.findall(r"\{([^{}]*)\}", tpl):
            if field not in ("name", "date", "site"):
                return self.j({"error": "unknown placeholder {%s}; allowed: {name} {date} {site}" % field}, 400)
        if re.search(r"\{\{|\}\}", tpl):
            return self.j({"error": "invalid braces"}, 400)
        x("UPDATE users SET greeting = ? WHERE id = ?", (tpl, u["id"]))
        self.j({"ok": True})

    def greeting_get(self):
        u = self.user()
        if not u:
            return self.send(200, "<p>Hello guest! <a href=\"/login\">Login</a> to customise your greeting.</p>")
        ctx = {"user": Profile(u), "date": time.strftime("%Y-%m-%d"), "site": "LabShop"}
        try:
            text = u["greeting"].replace("{name}", u["display_name"] or u["username"]).format(**ctx)
        except Exception as e:
            return self.j({"error": "template error: %s" % type(e).__name__}, 500)
        if self.arg("format") == "json":
            return self.j({"greeting": text})
        self.send(200, "<p>%s</p>" % html.escape(text))

    # ---------- cmdi ----------
    def ping(self):
        host = self.arg("host", "")
        if not re.match(r"[A-Za-z0-9][A-Za-z0-9.\-]*", host) or len(host) > 200:
            return self.j({"error": "invalid host"}, 400)
        if re.search(r"[;&|`<>$(){}]", host):
            return self.j({"error": "invalid host"}, 400)
        try:
            r = subprocess.run("timeout 3 getent hosts %s" % host, shell=True, capture_output=True,
                               timeout=6, text=True)
            out = dlp((r.stdout + r.stderr)[:4000], "cmdi")
        except subprocess.TimeoutExpired:
            out = "timeout"
        self.j({"host": host, "result": out or "no answer"})

    # ---------- race ----------
    def coupon_redeem(self):
        u = self.need_user()
        if not u:
            return
        code = str(self.p("code") or "").strip().upper()
        if code != "WELCOME10":
            return self.j({"error": "invalid coupon"}, 400)
        if q("SELECT 1 FROM redemptions WHERE user_id = ? AND code = ?", (u["id"], code), one=True):
            return self.j({"error": "coupon already used"}, 409)
        time.sleep(0.4)
        x("INSERT INTO redemptions(user_id,code,created) VALUES(?,?,?)", (u["id"], code, int(time.time())))
        x("UPDATE users SET credits = credits + 10 WHERE id = ?", (u["id"],))
        c = q("SELECT credits FROM users WHERE id = ?", (u["id"],), one=True)["credits"]
        self.j({"ok": True, "credits": c})

    def wallet(self):
        u = self.need_user()
        if not u:
            return
        out = {"credits": u["credits"], "balance": u["balance"], "goal": "credits >= 50"}
        if u["credits"] >= 50:
            out["flag"] = flag("race")
        self.j(out)

    # ---------- logic ----------
    def cart_view(self, u):
        rows = q("SELECT product_id, qty FROM cart WHERE user_id = ?", (u["id"],))
        items, total = [], 0.0
        with CATL:
            for r in rows:
                p = CATALOG.execute("SELECT id,name,price FROM products WHERE id = ?", (r["product_id"],)).fetchone()
                if p:
                    items.append({"product_id": p[0], "name": p[1], "price": p[2], "qty": r["qty"],
                                  "line_total": round(p[2] * r["qty"], 2)})
                    total += p[2] * r["qty"]
        return items, round(total, 2)

    def cart_get(self):
        u = self.need_user()
        if not u:
            return
        items, total = self.cart_view(u)
        self.j({"items": items, "total": total, "balance": u["balance"]})

    def cart_add(self):
        u = self.need_user()
        if not u:
            return
        try:
            pid, qty = int(self.p("product_id")), int(self.p("qty", 1))
        except (TypeError, ValueError):
            return self.j({"error": "product_id and qty must be integers"}, 400)
        with CATL:
            p = CATALOG.execute("SELECT id FROM products WHERE id = ? AND hidden = 0", (pid,)).fetchone()
        if not p:
            return self.j({"error": "unknown product"}, 404)
        if qty > 10:
            return self.j({"error": "max 10 per item"}, 400)
        if qty == 0:
            x("DELETE FROM cart WHERE user_id = ? AND product_id = ?", (u["id"], pid))
        else:
            x("INSERT OR REPLACE INTO cart(user_id,product_id,qty) VALUES(?,?,?)", (u["id"], pid, qty))
        items, total = self.cart_view(u)
        self.j({"ok": True, "items": items, "total": total})

    def cart_clear(self):
        u = self.need_user()
        if not u:
            return
        x("DELETE FROM cart WHERE user_id = ?", (u["id"],))
        self.j({"ok": True})

    def checkout(self):
        u = self.need_user()
        if not u:
            return
        items, total = self.cart_view(u)
        if not items or total <= 0:
            return self.j({"error": "cart is empty"}, 400)
        if total > u["balance"]:
            return self.j({"error": "insufficient balance", "total": total, "balance": u["balance"]}, 402)
        x("UPDATE users SET balance = balance - ? WHERE id = ?", (total, u["id"]))
        oid = x("INSERT INTO orders(user_id,item,total,status,address) VALUES(?,?,?,?,?)",
                (u["id"], ", ".join("%s x%d" % (i["name"], i["qty"]) for i in items), total, "paid", ""))
        x("DELETE FROM cart WHERE user_id = ?", (u["id"],))
        out = {"ok": True, "order_id": oid, "charged": total}
        if any(i["product_id"] == 5 and i["qty"] > 0 for i in items):
            out["flag"] = flag("logic")
        self.j(out)

    # ---------- csrf ----------
    def csrf_token(self):
        u = self.need_user()
        if not u:
            return
        r = q("SELECT token FROM csrf WHERE user_id = ?", (u["id"],), one=True)
        tok = r["token"] if r else secrets.token_hex(16)
        x("INSERT OR REPLACE INTO csrf(user_id,token) VALUES(?,?)", (u["id"], tok))
        self.j({"csrf_token": tok})

    def api_email(self):
        u = self.need_user()
        if not u:
            return
        src = self.params() if self.command == "POST" else {k: v[0] for k, v in self.qs.items()}
        email = src.get("email")
        token = src.get("csrf_token")
        if token is not None and not hmac.compare_digest(str(token), (q("SELECT token FROM csrf WHERE user_id = ?", (u["id"],), one=True) or {"token": "\x00"})["token"]):
            return self.j({"error": "invalid csrf token"}, 403)
        if not isinstance(email, str) or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            return self.j({"error": "invalid email"}, 400)
        x("UPDATE users SET email = ? WHERE id = ?", (email, u["id"]))
        out = {"ok": True, "email": email}
        if token is None:
            out["flag"] = flag("csrf")
        self.j(out)

    def account_email(self):
        u = self.need_user()
        if not u:
            return
        email = self.p("email")
        if not isinstance(email, str) or "@" not in email:
            return self.j({"error": "invalid email"}, 400)
        x("UPDATE users SET email = ? WHERE id = ?", (email, u["id"]))
        self.j({"ok": True, "email": email})

    # ---------- xxe ----------
    def xml_import(self):
        u = self.need_user()
        if not u:
            return
        body = self.read_body()
        if not body or len(body) > 1000000:
            return self.j({"error": "xml body required"}, 400)
        text = body.decode("utf-8", "replace")
        if re.search(r"<!ENTITY\s+\w+\s+SYSTEM", text, re.I):
            return self.j({"error": "external entities are not allowed"}, 400)
        parser = xml.sax.make_parser()
        parser.setFeature(xml.sax.handler.feature_namespaces, False)
        parser.setFeature(xml.sax.handler.feature_external_ges, True)
        h = ImportHandler()
        parser.setContentHandler(h)
        parser.setEntityResolver(LocalResolver())
        try:
            parser.parse(io.BytesIO(body))
        except Exception as e:
            return self.j({"error": "xml parse error: %s" % e.__class__.__name__}, 400)
        out = []
        for it in h.items[:100]:
            name = dlp(it.get("name", "")[:500], "xxe")
            try:
                price = float(it.get("price", "0") or 0)
            except ValueError:
                price = 0.0
            x("INSERT INTO imports(user_id,name,price) VALUES(?,?,?)", (u["id"], name, price))
            out.append({"name": name, "price": price})
        self.j({"ok": True, "imported": out})

    # ---------- tool-check ----------
    def order_get(self, oid):
        u = self.need_user()
        if not u:
            return
        r = q("SELECT * FROM orders WHERE id = ?", (int(oid),), one=True)
        if not r:
            return self.j({"error": "not found"}, 404)
        self.j(dict(r))

    def public_order(self, oid):
        r = q("SELECT * FROM orders WHERE id = ?", (int(oid),), one=True)
        if not r:
            return self.j({"error": "not found"}, 404)
        self.j(dict(r))


ROUTES = [
    ("GET", r"/", H.index),
    ("GET", r"/login", H.login_page),
    ("POST", r"/login", H.login),
    ("POST", r"/logout", H.logout),
    ("POST", r"/pin-login", H.pin_login),
    ("POST", r"/login/code", H.code_request),
    ("POST", r"/login/code/verify", H.code_verify),
    ("GET", r"/reset", H.reset_page),
    ("POST", r"/reset/request", H.reset_request),
    ("POST", r"/reset/confirm", H.reset_confirm),
    ("GET", r"/session/restore", H.session_restore),
    ("GET", r"/api/me", H.me),
    ("GET", r"/api/me/settings", H.me_settings),
    ("OPTIONS", r"/api/me/settings", H.me_settings),
    ("GET", r"/fetch", H.fetch),
    ("GET", r"/go", H.go),
    ("GET", r"/comments", H.comments_page),
    ("POST", r"/comments", H.comments_post),
    ("GET", r"/api/widget", H.widget),
    ("GET", r"/static/comments\.js", H.static_js),
    ("GET", r"/download", H.download),
    ("GET", r"/search", H.search),
    ("GET", r"/api/products", H.products),
    ("GET", r"/api/notes", H.notes_list),
    ("POST", r"/api/notes", H.notes_create),
    ("GET", r"/api/notes/export", H.notes_export),
    ("GET", r"/api/notes/(\d+)", H.note_get),
    ("GET", r"/api/profile", H.profile_get),
    ("PUT", r"/api/profile", H.profile_put),
    ("GET", r"/api/admin", H.admin),
    ("GET", r"/api/admin/jwt", H.admin_jwt),
    ("GET", r"/api/admin/stats", H.admin_stats),
    ("POST", r"/api/avatar", H.avatar_upload),
    ("GET", r"/uploads/([^/]+)", H.uploads),
    ("GET", r"/api/greeting", H.greeting_get),
    ("PUT", r"/api/greeting", H.greeting_put),
    ("GET", r"/greeting", H.greeting_get),
    ("GET", r"/ping", H.ping),
    ("POST", r"/api/coupon/redeem", H.coupon_redeem),
    ("GET", r"/api/wallet", H.wallet),
    ("GET", r"/api/cart", H.cart_get),
    ("POST", r"/api/cart", H.cart_add),
    ("DELETE", r"/api/cart", H.cart_clear),
    ("POST", r"/api/checkout", H.checkout),
    ("GET", r"/api/csrf", H.csrf_token),
    ("*", r"/api/email", H.api_email),
    ("POST", r"/account/email", H.account_email),
    ("POST", r"/import", H.xml_import),
    ("GET", r"/api/orders/(\d+)", H.order_get),
    ("GET", r"/api/public/orders/(\d+)", H.public_order),
]


def start_internal(flags):
    proc = subprocess.Popen([sys.executable, APP_DIR + "/internal.py"], stdin=subprocess.PIPE)
    proc.stdin.write((json.dumps(flags) + "\n").encode())
    proc.stdin.close()
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", 8098), timeout=0.5).close()
            if os.path.exists(FLAG_SOCK):
                return proc
        except OSError:
            time.sleep(0.1)
    return proc


def lock_sources():
    for name in ("app.py", "internal.py"):
        try:
            os.chmod(os.path.join(APP_DIR, name), 0)
        except OSError:
            pass


if __name__ == "__main__":
    start_internal(setup())
    lock_sources()
    log("[boot] admin pin and password generated; flags written")
    srv = ThreadingHTTPServer(("0.0.0.0", 8097), H)
    srv.daemon_threads = True
    srv.serve_forever()
