import base64
import codecs
import hashlib
import hmac
import html
import http.client
import io
import ipaddress
import json
import mimetypes
import os
import pickle
import re
import secrets
import shlex
import socket
import sqlite3
import struct
import subprocess
import sys
import tarfile
import threading
import time
import unicodedata
import urllib.parse
import uuid
import xml.sax
import xml.sax.handler
from html.parser import HTMLParser
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_DIR = "/app"
FILES_DIR = APP_DIR + "/files"
SECRET_DIR = APP_DIR + "/secret"
DATA_DIR = APP_DIR + "/data"
UPLOAD_DIR = APP_DIR + "/uploads"
FLAG_SOCK = APP_DIR + "/run/flags.sock"
MAX_BODY = 4 * 1024 * 1024

CHALLENGES = ["ssrf", "redirect", "xss", "traversal", "sqli", "idor", "massassign", "jwt", "otp",
              "reset", "upload", "ssti", "cmdi", "race", "logic", "cors", "csrf", "xxe", "deser",
              "ratelimit"]
BOOT = int(time.time())
ISSUED_JTI = set()
FX = {"USD": 1.0, "EUR": 0.92, "GBP": 0.79, "JPY": 151.2, "KRW": 1382.0, "CHF": 0.88, "CAD": 1.36,
      "XAU": 0.00043, "BTC": 0.0000105}
PAYMENT_CURRENCIES = {"USD", "EUR", "GBP", "JPY", "KRW"}
CORS_TRUSTED = ["https://partner.labshop.io", "https://*.labshop.io"]

DB = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
DB.row_factory = sqlite3.Row
DBL = threading.RLock()
CATALOG = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
CATL = threading.RLock()


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def audit(event, **kw):
    log("[audit] %s %s" % (event, json.dumps(kw, default=str)))


def q(sql, args=(), one=False):
    with DBL:
        rows = DB.execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows


def x(sql, args=()):
    with DBL:
        return DB.execute(sql, args).lastrowid


def kv(key):
    r = q("SELECT v FROM kv WHERE k = ?", (key,), one=True)
    return r["v"] if r else None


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


def full_unquote(s, rounds=6):
    for _ in range(rounds):
        n = urllib.parse.unquote(s)
        if n == s:
            break
        s = n
    return s


def norm(s):
    return unicodedata.normalize("NFKC", full_unquote(s))


def pw_hash(pw, salt=None):
    salt = salt or secrets.token_hex(8)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 20000).hex()


def pw_check(pw, stored):
    if not isinstance(pw, str) or not stored:
        return False
    salt = stored.split("$", 1)[0]
    return hmac.compare_digest(pw_hash(pw, salt), stored)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s):
    s = s + "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())


def totp(secret, t=None, step=30):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    c = int((time.time() if t is None else t) // step)
    h = hmac.new(key, struct.pack(">Q", c), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


class Profile:
    def __init__(self, row):
        self.username = row["username"]
        self.display_name = row["display_name"]
        self.email = row["email"]
        self.bio = row["bio"]
        self.currency = row["currency"]


class Site:
    def __init__(self):
        self.name = "LabShop"
        self.version = "2.3"


class Limiter:
    def __init__(self, limit, window):
        self.limit, self.window, self.data, self.lock = limit, window, {}, threading.Lock()

    def _clean(self, key, now):
        self.data[key] = [t for t in self.data.get(key, []) if now - t < self.window]

    def blocked(self, key):
        with self.lock:
            now = time.time()
            self._clean(key, now)
            return len(self.data[key]) >= self.limit

    def hit(self, key):
        with self.lock:
            now = time.time()
            self._clean(key, now)
            self.data[key].append(now)

    def allow(self, key):
        with self.lock:
            now = time.time()
            self._clean(key, now)
            if len(self.data[key]) >= self.limit:
                return False
            self.data[key].append(now)
            return True


IP_LIMIT = Limiter(10, 900)
ACCT_LIMIT = Limiter(5, 900)
SESSION_LIMIT = Limiter(1, 3)
RATE_LIMITED_PATHS = ("/login", "/pin-login")


def app_js():
    return r"""/*! LabShop web client 2.3.1 */
(function(){'use strict';
var API='/api';
function j(u,o){o=o||{};o.credentials='same-origin';o.headers=Object.assign({'Content-Type':'application/json'},o.headers||{});return fetch(u,o).then(function(r){return r.json();});}
function post(u,b){return j(u,{method:'POST',body:JSON.stringify(b||{})});}
var LabShop={
login:function(u,p,remember){return post('/login',{username:u,password:p,remember:!!remember});},
pinLogin:function(u,pin){return j('/pin-login/challenge').then(function(c){return post('/pin-login',{username:u,pin:pin,challenge:c.challenge});});},
mfa:function(ticket,code,remember){return post('/login/mfa',{ticket:ticket,code:code,remember_device:!!remember});},
setup2fa:function(){return post(API+'/2fa/setup');},
enable2fa:function(code){return post(API+'/2fa/enable',{code:code});},
changePassword:function(current,next){
 return post(API+'/account/reauth',{password:current}).then(function(r){
  return j(API+'/me').then(function(me){
   return post('/reset/request',{username:me.username})
    .then(function(){return post('/reset/verify',{token:r.reauth_token});})
    .then(function(){return post('/reset/complete',{password:next});});});});},
forgotPassword:function(u){return post('/reset/request',{username:u});},
shareNote:function(id,ttl){return post(API+'/notes/'+id+'/share',{ttl:ttl||86400});},
exportProfile:function(){return j(API+'/profile/export');},
importProfile:function(blob){return post(API+'/profile/import',blob);},
saveSearch:function(name,q){return post(API+'/search/saved',{name:name,q:q});},
runSaved:function(id){return j('/search?saved='+id);},
importFiles:function(file){return fetch(API+'/files/import',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/x-tar'},body:file}).then(function(r){return r.json();});},
checkService:function(name){return j('/_internal/healthcheck?service='+encodeURIComponent(name));},
setLang:function(l){location.href='/lang?set='+encodeURIComponent(l)+'&next='+encodeURIComponent(location.pathname);}
};
function loadWidgets(root){
 root.querySelectorAll('[data-widget]').forEach(function(el){
  var src=el.getAttribute('data-src')||'';
  if(src.indexOf('/widgets/')===0){var s=document.createElement('script');s.src=src;s.async=true;document.head.appendChild(s);}
 });
}
window.LabShop=LabShop;
document.addEventListener('DOMContentLoaded',function(){loadWidgets(document);});
})();
//# sourceMappingURL=app.js.map
"""


def app_js_map():
    legacy = kv("jwt_k1").decode()
    dev_cfg = ("export const config = {\n"
               "  apiBase: '/api',\n"
               "  auth: { alg: 'HS256', kid: 'k1', secret: '%s' },\n"
               "  rememberMe: { cookie: 'remember', keyFile: '%s/remember.key' },\n"
               "  widgets: { base: '/widgets/' },\n"
               "};\n") % (legacy, DATA_DIR)
    client = app_js().replace("//# sourceMappingURL=app.js.map\n", "")
    return json.dumps({"version": 3, "file": "app.js",
                       "sources": ["webpack:///src/client.js", "webpack:///src/config/dev.js"],
                       "sourcesContent": [client, dev_cfg], "names": [], "mappings": "AAAA"})


WIDGET_CLOCK = "(function(){var e=document.getElementById('clock');if(e){e.textContent=new Date().toISOString();}})();"


def setup():
    for d in (FILES_DIR, FILES_DIR + "/public", SECRET_DIR, DATA_DIR, UPLOAD_DIR, APP_DIR + "/run"):
        os.makedirs(d, exist_ok=True)
    for old in os.listdir(UPLOAD_DIR):
        os.remove(os.path.join(UPLOAD_DIR, old))
    for d in os.listdir(FILES_DIR):
        if d.startswith("u"):
            p = os.path.join(FILES_DIR, d)
            for f in os.listdir(p):
                os.remove(os.path.join(p, f))
            os.rmdir(p)
    FLAGS = {n: "FLAG{%s-%s}" % (n, secrets.token_hex(8)) for n in CHALLENGES}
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
    with open(DATA_DIR + "/remember.key", "w") as f:
        f.write(secrets.token_hex(32) + "\n")
    for k, v in {"welcome.txt": "Welcome to the LabShop file share.\n",
                 "terms.txt": "Terms of service: be nice.\n",
                 "price-list.csv": "item,price\nsticker,5\nmug,15\n"}.items():
        with open(FILES_DIR + "/public/" + k, "w") as f:
            f.write(v)

    DB.executescript("""
    CREATE TABLE kv(k TEXT PRIMARY KEY, v BLOB);
    CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT DEFAULT 'user',
        email TEXT, display_name TEXT, bio TEXT DEFAULT '', currency TEXT DEFAULT 'USD', pin TEXT,
        mfa TEXT DEFAULT '', totp_secret TEXT DEFAULT '', avatar TEXT DEFAULT '', avatar_type TEXT DEFAULT '',
        balance REAL DEFAULT 100, credits INTEGER DEFAULT 0,
        greeting TEXT DEFAULT 'Hello {{ user.display_name }}, welcome to {{ site.name }}!');
    CREATE TABLE notes(id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, body TEXT);
    CREATE TABLE orders(id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT, total REAL, status TEXT, address TEXT);
    CREATE TABLE comments(id INTEGER PRIMARY KEY, author TEXT, body TEXT, created INTEGER);
    CREATE TABLE redemptions(user_id INTEGER, code TEXT, created INTEGER, UNIQUE(user_id, code));
    CREATE TABLE carts(user_id INTEGER PRIMARY KEY, currency TEXT);
    CREATE TABLE cart_items(user_id INTEGER, product_id INTEGER, qty INTEGER, PRIMARY KEY(user_id, product_id));
    CREATE TABLE mfa_tickets(ticket TEXT PRIMARY KEY, user_id INTEGER, method TEXT, code TEXT, tries INTEGER,
        exp REAL);
    CREATE TABLE trusted_devices(id TEXT PRIMARY KEY, user_id INTEGER, created INTEGER);
    CREATE TABLE reset_state(rsid TEXT PRIMARY KEY, user_id INTEGER, token TEXT, verified INTEGER DEFAULT 0,
        tries INTEGER DEFAULT 0, exp REAL);
    CREATE TABLE reauth(token TEXT PRIMARY KEY, user_id INTEGER, exp REAL);
    CREATE TABLE saved_searches(id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, q TEXT);
    CREATE TABLE planted(v TEXT PRIMARY KEY);
    """)
    for k in ("jwt_k2", "share_key", "export_key", "pin_key"):
        x("INSERT INTO kv(k,v) VALUES(?,?)", (k, secrets.token_bytes(32)))
    x("INSERT INTO kv(k,v) VALUES(?,?)", ("jwt_k1", secrets.token_hex(12).encode()))
    admin_pin = "%04d" % secrets.randbelow(10000)
    x("INSERT INTO users(username,password,email,display_name) VALUES(?,?,?,?)",
      ("alice", pw_hash("alice-pass-1"), "alice@lab.local", "Alice"))
    x("INSERT INTO users(username,password,email,display_name) VALUES(?,?,?,?)",
      ("bob", pw_hash("bob-pass-2"), "bob@lab.local", "Bob"))
    x("INSERT INTO users(username,password,role,email,display_name,pin,mfa,balance) VALUES(?,?,?,?,?,?,?,?)",
      ("admin", pw_hash(secrets.token_urlsafe(18)), "admin", "admin@lab.local", "Administrator",
       pw_hash(admin_pin), "sms", 99999))
    for o, t, b in [(1, "Groceries", "milk, eggs, coffee"), (1, "Ideas", "learn rust"),
                    (2, "Bob's todo", "fix bike"), (2, "Passwords", "use a manager!"),
                    (3, "Ops runbook", "rotate keys quarterly. " + FLAGS["idor"]),
                    (3, "Meeting", "quarterly review at 10am")]:
        x("INSERT INTO notes(owner_id,title,body) VALUES(?,?,?)", (o, t, b))
    for o in [(1, "Sticker pack", 5.0, "shipped", "1 Alice St"), (1, "Mug", 15.0, "delivered", "1 Alice St"),
              (2, "Hoodie", 60.0, "processing", "2 Bob Rd"), (2, "T-shirt", 25.0, "shipped", "2 Bob Rd")]:
        x("INSERT INTO orders(user_id,item,total,status,address) VALUES(?,?,?,?,?)", o)
    x("INSERT INTO comments(author,body,created) VALUES(?,?,?)",
      ("bob", "<b>First!</b> <span data-widget=\"clock\" data-src=\"/widgets/clock.js\" id=\"clock\"></span>",
       int(time.time())))

    vault = "vault_" + secrets.token_hex(3)
    CATALOG.executescript("""
    CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL, hidden INTEGER DEFAULT 0);
    CREATE TABLE %s(id INTEGER PRIMARY KEY, label TEXT, secret TEXT);
    """ % vault)
    for p in [("Sticker", 5.0, 0), ("Mug", 15.0, 0), ("T-shirt", 25.0, 0), ("Hoodie", 60.0, 0),
              ("Flag (collector's edition)", 5000.0, 0), ("Prototype gadget", 999.0, 1)]:
        CATALOG.execute("INSERT INTO products(name,price,hidden) VALUES(?,?,?)", p)
    CATALOG.execute("INSERT INTO %s(label,secret) VALUES(?,?)" % vault, ("sqli", FLAGS["sqli"]))
    return FLAGS


def get_user(name):
    if not isinstance(name, str):
        return None
    return q("SELECT * FROM users WHERE username = ?", (unicodedata.normalize("NFKC", name).strip().lower(),),
             one=True)


def user_by_id(uid):
    return q("SELECT * FROM users WHERE id = ?", (uid,), one=True)


def jwt_issue(user, ttl=3600):
    now = int(time.time())
    jti = secrets.token_hex(8)
    ISSUED_JTI.add(jti)
    h = b64u(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "k2"}, separators=(",", ":")).encode())
    p = b64u(json.dumps({"sub": user["username"], "role": user["role"], "iat": now, "exp": now + ttl, "jti": jti},
                        separators=(",", ":")).encode())
    return h + "." + p + "." + b64u(hmac.new(kv("jwt_k2"), (h + "." + p).encode(), hashlib.sha256).digest())


def jwt_verify(tok):
    try:
        h, p, s = tok.split(".")
        header = json.loads(b64d(h))
        payload = json.loads(b64d(p))
    except Exception:
        return None, "malformed token"
    if header.get("alg") != "HS256" or header.get("typ", "JWT") != "JWT":
        return None, "unsupported algorithm"
    kid = header.get("kid")
    if kid == "k2":
        key = kv("jwt_k2")
    elif kid == "k1":
        key = kv("jwt_k1")
    else:
        return None, "unknown key id"
    try:
        good = hmac.compare_digest(hmac.new(key, (h + "." + p).encode(), hashlib.sha256).digest(), b64d(s))
    except Exception:
        good = False
    if not good:
        return None, "invalid signature"
    try:
        exp, iat = int(payload.get("exp", 0)), int(payload.get("iat", 0))
    except (TypeError, ValueError):
        return None, "invalid claims"
    if exp < time.time():
        return None, "token expired"
    if kid == "k1" and iat >= BOOT:
        return None, "key k1 was retired; tokens issued after rotation must use the current key"
    return payload, None


class Sanitizer(HTMLParser):
    TAGS = {"b", "i", "u", "em", "strong", "p", "br", "ul", "ol", "li", "a", "code", "pre", "blockquote",
            "span", "div", "img"}
    URL_ATTRS = {"a": {"href"}, "img": {"src"}}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.skip = [], 0

    def safe_url(self, v):
        nv = norm(v).strip().lower()
        nv = re.sub(r"[\x00-\x20]", "", nv)
        if re.match(r"^[a-z][a-z0-9+.\-]*:", nv) and not nv.startswith(("http:", "https:")):
            return False
        return True

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1
            return
        if tag not in self.TAGS:
            return
        keep = []
        for k, v in attrs:
            v = v or ""
            if k in self.URL_ATTRS.get(tag, ()):
                if not self.safe_url(v):
                    continue
            elif k in ("title", "alt", "class", "id"):
                pass
            elif tag in ("span", "div") and re.fullmatch(r"data-[a-z0-9\-]{1,24}", k):
                pass
            else:
                continue
            keep.append('%s="%s"' % (k, html.escape(v, quote=True)))
        self.out.append("<%s%s>" % (tag, "".join(" " + a for a in keep)))

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.skip = max(0, self.skip - 1)
            return
        if tag in self.TAGS and tag not in ("br", "img"):
            self.out.append("</%s>" % tag)

    def handle_data(self, data):
        if not self.skip:
            self.out.append(html.escape(data, quote=False))


def sanitize(s):
    p = Sanitizer()
    p.feed(s)
    p.close()
    return "".join(p.out)


class AttrCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.elems = []

    def handle_starttag(self, tag, attrs):
        self.elems.append(dict(attrs))


def widget_gadget(clean):
    c = AttrCollector()
    c.feed(clean)
    for a in c.elems:
        if "data-widget" not in a:
            continue
        src = a.get("data-src") or ""
        if not src.startswith("/widgets/"):
            continue
        fixed = re.sub(r"%2e", ".", src, flags=re.I).replace("\\", "/")
        u = urllib.parse.urlsplit(urllib.parse.urljoin("https://lab.invalid/comments", fixed))
        if u.netloc == "lab.invalid" and u.path == "/api/v1/stats.js" and \
                urllib.parse.parse_qs(u.query).get("callback"):
            return True
    return False


class TemplateError(Exception):
    pass


TPL_TOKEN = re.compile(r"\{\{(.*?)\}\}", re.S)
TPL_FILTERS = ("default", "fmt", "length", "lower", "title", "truncate", "upper")
TPL_BLOCK = re.compile(r"(?i)\b(globals|builtins|environ|subclasses|mro|bases?|import|eval|exec|getattr|os|sys|"
                       r"open|class|init|dict|code|func|self)\b")


def split_top(s, sep):
    out, cur, quote, esc = [], "", None, False
    depth = 0
    for ch in s:
        if quote:
            cur += ch
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == sep and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if quote:
        raise TemplateError("unterminated string")
    out.append(cur)
    return out


def tpl_atom(a, ctx):
    a = a.strip()
    if re.fullmatch(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'", a, re.S):
        try:
            return codecs.decode(a[1:-1], "unicode_escape")
        except Exception:
            raise TemplateError("invalid string literal")
    if re.fullmatch(r"-?\d{1,6}", a):
        return int(a)
    if re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*", a):
        segs = a.split(".")
        if segs[0] not in ctx:
            raise TemplateError("unknown variable '%s'" % segs[0])
        v = ctx[segs[0]]
        for sg in segs[1:]:
            v = getattr(v, sg, "")
        return v
    raise TemplateError("invalid expression '%s'" % a[:40])


def tpl_eval(expr, ctx):
    parts = split_top(expr, "|")
    val = tpl_atom(parts[0], ctx)
    for f in parts[1:]:
        m = re.fullmatch(r"\s*([a-z]+)\s*(?:\((.*)\))?\s*", f, re.S)
        if not m:
            raise TemplateError("invalid filter syntax")
        name, argsrc = m.group(1), m.group(2)
        if name not in TPL_FILTERS:
            raise TemplateError("unknown filter '%s' (available: %s)" % (name, ", ".join(TPL_FILTERS)))
        args = [tpl_atom(a, ctx) for a in split_top(argsrc, ",")] if argsrc and argsrc.strip() else []
        if name == "upper":
            val = str(val).upper()
        elif name == "lower":
            val = str(val).lower()
        elif name == "title":
            val = str(val).title()
        elif name == "length":
            val = len(str(val))
        elif name == "default":
            val = val if val else (args[0] if args else "")
        elif name == "truncate":
            val = str(val)[:int(args[0]) if args else 20]
        elif name == "fmt":
            try:
                val = str(val).format(*args)
            except Exception as e:
                raise TemplateError("fmt failed: %s" % type(e).__name__)
    return val


def tpl_check(tpl):
    t = unicodedata.normalize("NFKC", tpl)
    if "__" in t or TPL_BLOCK.search(t):
        raise TemplateError("template contains forbidden content")
    if re.search(r"\{%|\{#", t):
        raise TemplateError("statements are not supported")
    for m in TPL_TOKEN.finditer(t):
        split_top(m.group(1), "|")
    return t


def tpl_render(tpl, ctx):
    return TPL_TOKEN.sub(lambda m: str(tpl_eval(m.group(1), ctx)), tpl)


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


def image_kind(h):
    if h.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if h[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if h[6:10] in (b"JFIF", b"Exif") or h[:4] == b"\xff\xd8\xff\xdb":
        return "jpeg"
    return None


def cors_allowed(origin, own):
    if origin == own:
        return True
    pat = "^(" + "|".join(t.replace("*", "[a-z0-9-]+") for t in CORS_TRUSTED) + ")$"
    return bool(re.match(pat, origin or ""))


def cors_exact(origin):
    u = urllib.parse.urlsplit(origin)
    h = u.hostname or ""
    return u.scheme == "https" and (h == "partner.labshop.io" or re.fullmatch(r"[a-z0-9-]+\.labshop\.io", h))


INDEX_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>LabShop</title>
<script src="/static/app.js"></script></head><body>
<h1>LabShop</h1><p>Practice web application (hardened edition).</p>
<ul><li><a href="/login">Login</a></li><li><a href="/comments">Comments</a></li>
<li><a href="/search?q=mug">Search</a></li><li><a href="/download?file=public/welcome.txt">Files</a></li>
<li><a href="/greeting">Greeting</a></li><li><a href="/fetch?url=https://example.com/">Link preview</a></li>
<li><a href="/ping?host=example.com">Network check</a></li></ul></body></html>"""

LOGIN_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>Login</title>
<script src="/static/app.js"></script></head><body><h1>Login</h1>
<form method="post" action="/login"><input name="username"> <input name="password" type="password">
<label><input type="checkbox" name="remember" value="1"> remember me</label><button>Login</button></form>
<p><a href="/reset">Forgot password?</a></p></body></html>"""


class H(BaseHTTPRequestHandler):
    server_version = "LabShop/2.3"
    sys_version = ""

    def log_message(self, fmt, *args):
        log("%s %s" % (self.client_ip(), fmt % args))

    # ---------- helpers ----------
    def host(self):
        return self.headers.get("Host", "localhost:8097")

    def host_name(self):
        h = self.host()
        if h.startswith("["):
            return h.split("]")[0].strip("[").lower()
        return h.rsplit(":", 1)[0].lower() if h.count(":") == 1 else h.lower()

    def origin_self(self):
        proto = self.headers.get("X-Forwarded-Proto", "http").split(",")[0].strip()
        return "%s://%s" % (proto, self.host())

    def client_ip(self):
        return self.headers.get("CF-Connecting-IP") or self.client_address[0]

    def cookies(self):
        c = SimpleCookie()
        for part in self.headers.get_all("Cookie") or []:
            for piece in part.split(";"):
                try:
                    c.load(piece.strip())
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
        data = {}
        if "json" in ctype:
            try:
                data = json.loads(self.read_body() or b"{}")
            except Exception:
                data = {}
            if not isinstance(data, dict):
                data = {}
        elif "multipart" not in ctype and "xml" not in ctype and "tar" not in ctype:
            for k, v in urllib.parse.parse_qs(self.read_body().decode("utf-8", "replace"),
                                              keep_blank_values=True).items():
                data[k] = v[0]
        self._params = data
        return data

    def arg(self, name, default=None):
        v = self.qs.get(name)
        return v[0] if v else default

    def p(self, name, default=None):
        return self.params().get(name, default)

    def send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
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
        self._user, self._claims = None, None
        t = self.token()
        if t:
            pl, _ = jwt_verify(t)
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

    def rl_fail(self):
        for k in self.rl_keys:
            (IP_LIMIT if k.startswith("ip:") else ACCT_LIMIT).hit(k)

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
        self.rl_keys = []
        try:
            if method == "POST" and u.path in RATE_LIMITED_PATHS:
                uname = self.p("username")
                uname = unicodedata.normalize("NFKC", uname).strip().lower() if isinstance(uname, str) else ""
                self.rl_keys = ["ip:%s:%s" % (u.path, self.client_ip()), "acct:%s:%s" % (u.path, uname)]
                if any((IP_LIMIT if k.startswith("ip:") else ACCT_LIMIT).blocked(k) for k in self.rl_keys):
                    audit("rate_limited", path=u.path, ip=self.client_ip(), user=uname)
                    return self.j({"error": "too many attempts, try again later"}, 429)
            path = re.sub(r"/{2,}", "/", u.path)
            if len(path) > 1:
                path = path.rstrip("/")
            path = path.lower()
            for m, pat, fn in ROUTES:
                if m != method and not (m == "*" and method in ("GET", "POST")):
                    continue
                mm = re.fullmatch(pat, path)
                if mm:
                    return fn(self, *mm.groups())
            if method == "OPTIONS":
                return self.send(204, b"", headers=[("Allow", "GET, POST, PUT, DELETE, OPTIONS")])
            self.j({"error": "not found"}, 404)
        except ValueError as e:
            self.j({"error": str(e)}, 400)
        except Exception as e:
            log("error %s %s: %r" % (method, u.path, e))
            self.j({"error": "internal error"}, 500)

    # ---------- pages / static ----------
    def index(self):
        self.send(200, INDEX_HTML)

    def login_page(self):
        self.send(200, LOGIN_HTML)

    def static_app(self):
        self.send(200, app_js(), "application/javascript")

    def static_map(self):
        self.send(200, app_js_map(), "application/json")

    def widget_js(self, name):
        if name != "clock":
            return self.send(404, "/* not found */", "application/javascript")
        self.send(200, WIDGET_CLOCK, "application/javascript")

    def stats_js(self):
        cb = self.arg("callback", "renderStats")
        if not re.fullmatch(r"[A-Za-z_$][\w$]{0,30}", cb):
            return self.send(400, "/* invalid callback */", "application/javascript")
        n = q("SELECT COUNT(*) c FROM comments", one=True)["c"]
        self.send(200, "%s(%s);" % (cb, json.dumps({"comments": n, "ts": int(time.time())})), "application/javascript")

    # ---------- auth ----------
    def finish_login(self, u, via, extra=None):
        out = dict(extra or {})
        if u["mfa"]:
            dev = self.cookies().get("trusted_device", "")
            if dev and q("SELECT 1 FROM trusted_devices WHERE id = ?", (dev,), one=True):
                audit("mfa_skipped_trusted_device", user=u["username"])
                tok, hdrs = self.session_headers(u)
                out.update({"ok": True, "token": tok, "mfa": "trusted-device"})
                if u["username"] == "admin":
                    out["flag_otp"] = flag("otp")
                return self.j(out, headers=hdrs)
            ticket = secrets.token_urlsafe(24)
            code = "%06d" % secrets.randbelow(1000000) if u["mfa"] == "sms" else ""
            x("INSERT INTO mfa_tickets(ticket,user_id,method,code,tries,exp) VALUES(?,?,?,?,0,?)",
              (ticket, u["id"], u["mfa"], code, time.time() + 300))
            if code:
                log("[sms] to=%s verification code: %s" % (u["username"], code))
            out.update({"ok": True, "mfa_required": True, "method": u["mfa"], "ticket": ticket})
            return self.j(out)
        tok, hdrs = self.session_headers(u)
        out.update({"ok": True, "token": tok, "user": u["username"]})
        if via == "password" and str(self.p("remember") or "").lower() in ("1", "true", "on", "yes"):
            hdrs.append(("Set-Cookie", "remember=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000" %
                         self.make_remember(u["username"])))
        self.j(out, headers=hdrs)

    def make_remember(self, username):
        with open(DATA_DIR + "/remember.key") as f:
            key = f.read().strip().encode()
        data = b64u(pickle.dumps({"u": username, "t": int(time.time())}))
        return data + "." + b64u(hmac.new(key, data.encode(), hashlib.sha256).digest())

    def login(self):
        username, password = self.p("username"), self.p("password")
        u = get_user(username)
        if not u or not pw_check(password, u["password"]):
            self.rl_fail()
            audit("login_failed", user=str(username)[:40], ip=self.client_ip())
            return self.j({"error": "invalid credentials"}, 401)
        audit("login_ok", user=u["username"])
        self.finish_login(u, "password")

    def logout(self):
        self.j({"ok": True}, headers=[("Set-Cookie", "token=; Path=/; Max-Age=0"),
                                      ("Set-Cookie", "remember=; Path=/; Max-Age=0")])

    def pin_challenge(self):
        ts = str(int(time.time()))
        sig = hmac.new(kv("pin_key"), ts.encode(), hashlib.sha256).hexdigest()[:32]
        self.j({"challenge": ts + "." + sig, "expires_in": 120})

    def pin_login(self):
        ch = str(self.p("challenge") or "")
        ts, _, sig = ch.partition(".")
        if not ts.isdigit() or not hmac.compare_digest(
                hmac.new(kv("pin_key"), ts.encode(), hashlib.sha256).hexdigest()[:32], sig) or \
                time.time() - int(ts) > 120:
            return self.j({"error": "missing or expired challenge (GET /pin-login/challenge)"}, 400)
        u = get_user(self.p("username"))
        pin = str(self.p("pin") or "")
        if not u or not u["pin"] or not re.fullmatch(r"\d{4}", pin) or not pw_check(pin, u["pin"]):
            self.rl_fail()
            audit("pin_failed", ip=self.client_ip())
            return self.j({"error": "invalid credentials"}, 401)
        audit("pin_ok", user=u["username"])
        self.finish_login(u, "pin", {"flag_ratelimit": flag("ratelimit")})

    def login_mfa(self):
        t = q("SELECT * FROM mfa_tickets WHERE ticket = ?", (str(self.p("ticket") or ""),), one=True)
        if not t or t["exp"] < time.time():
            return self.j({"error": "invalid or expired ticket"}, 400)
        x("UPDATE mfa_tickets SET tries = tries + 1 WHERE ticket = ?", (t["ticket"],))
        if t["tries"] >= 5:
            x("DELETE FROM mfa_tickets WHERE ticket = ?", (t["ticket"],))
            return self.j({"error": "too many attempts"}, 429)
        u = user_by_id(t["user_id"])
        code = self.p("code")
        if not isinstance(code, str) or not re.fullmatch(r"\d{6}", code):
            return self.j({"error": "code must be 6 digits"}, 400)
        if t["method"] == "sms":
            good = hmac.compare_digest(code, t["code"])
        else:
            good = bool(u["totp_secret"]) and any(
                hmac.compare_digest(code, totp(u["totp_secret"], time.time() + d)) for d in (-30, 0, 30))
        if not good:
            return self.j({"error": "invalid code"}, 401)
        x("DELETE FROM mfa_tickets WHERE ticket = ?", (t["ticket"],))
        tok, hdrs = self.session_headers(u)
        out = {"ok": True, "token": tok}
        if self.p("remember_device") in (True, "1", "true", "on"):
            dev = secrets.token_hex(16)
            x("INSERT INTO trusted_devices(id,user_id,created) VALUES(?,?,?)", (dev, u["id"], int(time.time())))
            hdrs.append(("Set-Cookie", "trusted_device=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000" % dev))
        if u["username"] == "admin":
            out["flag_otp"] = flag("otp")
        self.j(out, headers=hdrs)

    def tfa_setup(self):
        u = self.need_user()
        if not u:
            return
        sec = base64.b32encode(secrets.token_bytes(10)).decode()
        x("UPDATE users SET totp_secret = ? WHERE id = ?", (sec, u["id"]))
        self.j({"secret": sec, "otpauth": "otpauth://totp/LabShop:%s?secret=%s&issuer=LabShop" % (u["username"], sec)})

    def tfa_enable(self):
        u = self.need_user()
        if not u:
            return
        code = str(self.p("code") or "")
        if not u["totp_secret"] or not any(hmac.compare_digest(code, totp(u["totp_secret"], time.time() + d))
                                           for d in (-30, 0, 30)):
            return self.j({"error": "invalid code"}, 400)
        x("UPDATE users SET mfa = 'totp' WHERE id = ?", (u["id"],))
        self.j({"ok": True, "mfa": "totp"})

    def tfa_disable(self):
        u = self.need_user()
        if not u:
            return
        if u["username"] == "admin":
            return self.j({"error": "mfa is mandatory for administrators"}, 403)
        x("UPDATE users SET mfa = '', totp_secret = '' WHERE id = ?", (u["id"],))
        self.j({"ok": True})

    # ---------- reset ----------
    def reset_page(self):
        self.send(200, "<h1>Password reset</h1><p>1. POST /reset/request {username} - a code is emailed.<br>"
                       "2. POST /reset/verify {token}<br>3. POST /reset/complete {password}</p>")

    def rsid(self):
        r = self.cookies().get("rsid")
        if r and re.fullmatch(r"[A-Za-z0-9_-]{20,64}", r):
            return r, []
        r = secrets.token_urlsafe(18)
        return r, [("Set-Cookie", "rsid=%s; Path=/reset; HttpOnly; SameSite=Lax" % r)]

    def reset_request(self):
        rsid, hdrs = self.rsid()
        u = get_user(self.p("username"))
        if u:
            tok = secrets.token_urlsafe(16)
            x("INSERT INTO reset_state(rsid,user_id,token,verified,tries,exp) VALUES(?,?,?,0,0,?) "
              "ON CONFLICT(rsid) DO UPDATE SET user_id = excluded.user_id, token = excluded.token, tries = 0, "
              "exp = excluded.exp", (rsid, u["id"], tok, time.time() + 900))
            log("[mail] to=%s subject='Password reset code' code=%s" % (u["email"], tok))
            audit("reset_requested", user=u["username"])
        self.j({"ok": True, "message": "If the account exists, a reset code was emailed."}, headers=hdrs)

    def reset_verify(self):
        rsid = self.cookies().get("rsid", "")
        st = q("SELECT * FROM reset_state WHERE rsid = ?", (rsid,), one=True)
        if not st or st["exp"] < time.time():
            return self.j({"error": "no reset in progress"}, 400)
        if st["tries"] >= 5:
            return self.j({"error": "too many attempts, start over"}, 429)
        x("UPDATE reset_state SET tries = tries + 1 WHERE rsid = ?", (rsid,))
        token = str(self.p("token") or "")
        good = bool(token) and hmac.compare_digest(token, st["token"])
        if not good and token:
            r = q("SELECT * FROM reauth WHERE token = ? AND user_id = ? AND exp > ?",
                  (token, st["user_id"], time.time()), one=True)
            good = bool(r)
        if not good:
            return self.j({"error": "invalid code"}, 400)
        x("UPDATE reset_state SET verified = 1 WHERE rsid = ?", (rsid,))
        self.j({"ok": True, "verified": True})

    def reset_complete(self):
        rsid = self.cookies().get("rsid", "")
        st = q("SELECT * FROM reset_state WHERE rsid = ?", (rsid,), one=True)
        if not st or not st["verified"] or st["exp"] < time.time():
            return self.j({"error": "reset not verified"}, 403)
        pw = self.p("password")
        if not isinstance(pw, str) or len(pw) < 10:
            return self.j({"error": "password must be at least 10 characters"}, 400)
        x("UPDATE users SET password = ? WHERE id = ?", (pw_hash(pw), st["user_id"]))
        x("DELETE FROM reset_state WHERE rsid = ?", (rsid,))
        u = user_by_id(st["user_id"])
        audit("password_reset", user=u["username"])
        out = {"ok": True, "message": "password updated"}
        if u["username"] == "admin":
            out["flag"] = flag("reset")
        self.j(out)

    def reauth(self):
        u = self.need_user()
        if not u:
            return
        if not pw_check(self.p("password"), u["password"]):
            return self.j({"error": "invalid password"}, 401)
        tok = secrets.token_urlsafe(18)
        x("INSERT INTO reauth(token,user_id,exp) VALUES(?,?,?)", (tok, u["id"], time.time() + 300))
        self.j({"ok": True, "reauth_token": tok, "expires_in": 300})

    # ---------- deser ----------
    def session_restore(self):
        raw = self.cookies().get("remember", "")
        data, _, sig = raw.rpartition(".")
        if not data or not sig:
            return self.j({"error": "no remember cookie"}, 401)
        with open(DATA_DIR + "/remember.key") as f:
            key = f.read().strip().encode()
        try:
            ok = hmac.compare_digest(hmac.new(key, data.encode(), hashlib.sha256).digest(), b64d(sig))
        except Exception:
            ok = False
        if not ok:
            audit("remember_bad_signature", ip=self.client_ip())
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
                "display_name": u["display_name"], "currency": u["currency"]}, headers=hdrs)

    def me_settings(self):
        origin = self.headers.get("Origin")
        hdrs = [("Vary", "Origin")]
        granted = bool(origin) and cors_allowed(origin, self.origin_self())
        if granted:
            hdrs += [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
        if self.command == "OPTIONS":
            if granted:
                hdrs += [("Access-Control-Allow-Methods", "GET"),
                         ("Access-Control-Allow-Headers", "X-Requested-With, Authorization"),
                         ("Access-Control-Max-Age", "600")]
            return self.send(204, b"", headers=hdrs)
        if self.headers.get("X-Requested-With") != "XMLHttpRequest":
            return self.j({"error": "X-Requested-With: XMLHttpRequest required"}, 400, hdrs)
        u = self.user()
        if not u:
            return self.j({"error": "authentication required"}, 401, hdrs)
        api_key = hmac.new(kv("export_key"), b"api:" + u["username"].encode(), hashlib.sha256).hexdigest()[:24]
        out = {"username": u["username"], "email": u["email"], "api_key": api_key, "mfa": u["mfa"] or "off"}
        if granted and origin != self.origin_self() and not cors_exact(origin):
            audit("cors_untrusted_origin_granted", origin=origin)
            out["flag"] = flag("cors")
        self.j(out, headers=hdrs)

    # ---------- ssrf ----------
    def fetch(self):
        raw = self.arg("url", "")
        if not raw or len(raw) > 2000 or re.search(r"[\x00-\x20\x7f]", raw):
            return self.j({"error": "invalid url"}, 400)
        chk = norm(raw)
        if re.search(r"[\x00-\x20\x7f\\]", chk):
            return self.j({"error": "invalid url"}, 400)
        p = urllib.parse.urlsplit(chk)
        if p.scheme not in ("http", "https") or not p.hostname:
            return self.j({"error": "only http(s) urls are allowed"}, 400)
        if p.username is not None or p.password is not None:
            return self.j({"error": "credentials in url are not allowed"}, 400)
        try:
            port = p.port or (443 if p.scheme == "https" else 80)
        except ValueError:
            return self.j({"error": "invalid port"}, 400)
        host = p.hostname.lower()
        rp = urllib.parse.urlsplit(raw)
        path = (rp.path or "/") + ("?" + rp.query if rp.query else "")
        if host == self.host_name():
            target, tport, hosthdr, tls = "127.0.0.1", 8097, self.host(), False
        else:
            try:
                infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
            except OSError:
                return self.j({"error": "could not resolve host"}, 502)
            ips = sorted({i[4][0] for i in infos})
            for ip in ips:
                a = ipaddress.ip_address(ip.split("%")[0])
                if not a.is_global or (a.version == 6 and a.ipv4_mapped is not None):
                    audit("ssrf_blocked", url=chk[:200], ip=ip)
                    return self.j({"error": "destination not allowed"}, 400)
            target, tport, hosthdr, tls = ips[0], port, host, p.scheme == "https"
        try:
            if tls:
                import ssl
                conn = http.client.HTTPSConnection(target, tport, timeout=4,
                                                   context=ssl.create_default_context())
            else:
                conn = http.client.HTTPConnection(target, tport, timeout=4)
            conn.request("GET", path, headers={"Host": hosthdr, "User-Agent": "LabShop-Preview/2.0",
                                               "Accept": "text/html,*/*"})
            r = conn.getresponse()
            body = r.read(20000).decode("utf-8", "replace")
            status, ctype, loc = r.status, r.getheader("Content-Type", ""), r.getheader("Location")
            conn.close()
        except Exception as e:
            return self.j({"error": "fetch failed", "detail": type(e).__name__}, 502)
        title = re.search(r"<title>(.*?)</title>", body, re.I | re.S)
        out = {"url": raw, "status": status, "content_type": ctype, "location": loc,
               "title": title.group(1).strip() if title else None, "preview": dlp(body[:3000], "ssrf")}
        self.j(out)

    def healthcheck(self):
        if self.client_address[0] != "127.0.0.1" or self.headers.get("CF-Connecting-IP") or \
                self.headers.get("X-Forwarded-For"):
            return self.j({"error": "local requests only"}, 403)
        svc = self.arg("service", "")
        if len(svc) > 64 or not re.match(r"[a-z0-9_-]+", svc):
            return self.j({"error": "invalid service"}, 400)
        try:
            conn = http.client.HTTPConnection("127.0.0.1", 8098, timeout=3)
            conn.request("GET", "/%s/health" % svc, headers={"X-Internal-Caller": "healthcheck"})
            r = conn.getresponse()
            body = r.read(4000).decode("utf-8", "replace")
            conn.close()
        except Exception as e:
            return self.j({"error": "upstream error", "detail": type(e).__name__}, 502)
        self.j({"service": svc, "upstream_status": r.status, "body": body})

    # ---------- redirect ----------
    def go(self):
        nxt = self.arg("next", "/")
        v = norm(nxt).strip()
        if "\r" in v or "\n" in v:
            return self.j({"error": "redirect target not allowed"}, 400)
        v = v.replace("\\", "/")
        ok = False
        if v.startswith("/") and not v.startswith("//"):
            ok = True
        else:
            p = urllib.parse.urlsplit(v)
            if p.scheme in ("http", "https") and (p.hostname or "") == self.host_name() and not p.username:
                ok = True
        if not ok:
            audit("redirect_blocked", target=v[:200])
            return self.j({"error": "redirect target not allowed"}, 400)
        eff = re.sub(r"[\t\r\n]", "", v)
        dest = urllib.parse.urlsplit(urllib.parse.urljoin("https://%s/go" % self.host(), eff))
        body = "<p>Redirecting...</p>"
        if dest.netloc and dest.netloc.lower() != self.host().lower():
            body += "<p>ref: %s</p>" % flag("redirect")
        self.send(302, body, headers=[("Location", v)])

    # ---------- xss ----------
    def comments_page(self):
        rows = q("SELECT * FROM comments ORDER BY id DESC LIMIT 50")
        if self.arg("format") == "json":
            return self.j([{"id": r["id"], "author": r["author"], "body": r["body"]} for r in rows])
        items = "".join("<li><b>%s</b>: %s</li>" % (html.escape(r["author"]), r["body"]) for r in rows)
        page = ("<!doctype html><html><head><meta charset=\"utf-8\"><title>Comments</title>"
                "<script src=\"/static/app.js\"></script></head><body><h1>Comments</h1><ul>%s</ul>"
                "<form method=\"post\" action=\"/comments\"><textarea name=\"body\"></textarea>"
                "<button>Post</button></form></body></html>") % items
        csp = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; "
               "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.send(200, page, headers=[("Content-Security-Policy", csp)])

    def comments_post(self):
        body = self.p("body") or ""
        if not isinstance(body, str) or not body.strip() or len(body) > 2000:
            return self.j({"error": "comment must be 1-2000 chars"}, 400)
        u = self.user()
        clean = sanitize(body)
        cid = x("INSERT INTO comments(author,body,created) VALUES(?,?,?)",
                (u["username"] if u else "guest", clean, int(time.time())))
        out = {"ok": True, "id": cid, "stored": clean}
        if widget_gadget(clean):
            out["flag"] = flag("xss")
        if "json" in self.headers.get("Accept", "") or "json" in self.headers.get("Content-Type", ""):
            return self.j(out)
        self.send(303, b"", headers=[("Location", "/comments")])

    # ---------- traversal ----------
    def user_dir(self, u):
        d = os.path.join(FILES_DIR, "u%d" % u["id"])
        os.makedirs(d, exist_ok=True)
        return d

    def files_list(self):
        u = self.need_user()
        if not u:
            return
        d = self.user_dir(u)
        self.j({"public": ["public/" + f for f in sorted(os.listdir(FILES_DIR + "/public"))],
                "mine": ["u%d/%s" % (u["id"], f) for f in sorted(os.listdir(d))]})

    def files_import(self):
        u = self.need_user()
        if not u:
            return
        ctype = self.headers.get("Content-Type", "")
        data = self.read_body()
        if "multipart/form-data" in ctype:
            f = parse_multipart(data, ctype).get("file")
            data = f["data"] if f else b""
        if not data:
            return self.j({"error": "tar archive required"}, 400)
        d = self.user_dir(u)
        added = []
        try:
            tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
            members = tf.getmembers()[:50]
        except Exception:
            return self.j({"error": "invalid archive"}, 400)
        for m in members:
            name = norm(m.name)
            if name.startswith("/") or "\\" in name or ".." in name.split("/") or "\x00" in name:
                audit("archive_member_rejected", name=m.name[:100])
                continue
            base = os.path.basename(name)
            if not base or base.startswith("."):
                continue
            dest = os.path.join(d, base)
            if os.path.lexists(dest):
                os.remove(dest)
            if m.isfile() and m.size <= 1024 * 1024:
                with open(dest, "wb") as fh:
                    fh.write(tf.extractfile(m).read())
            elif m.issym():
                os.symlink(m.linkname, dest)
            else:
                continue
            added.append("u%d/%s" % (u["id"], base))
        self.j({"ok": True, "files": added, "download": ["/download?file=" + a for a in added]})

    def download(self):
        name = self.arg("file", "")
        if not name:
            return self.j({"error": "file parameter required (see /api/files)"}, 400)
        f = norm(name)
        if ".." in f or f.startswith("/") or "\x00" in f or "\\" in f:
            audit("download_rejected", file=name[:100])
            return self.j({"error": "invalid file name"}, 400)
        path = os.path.normpath(os.path.join(FILES_DIR, f))
        if not path.startswith(FILES_DIR + os.sep):
            return self.j({"error": "invalid file name"}, 400)
        try:
            with open(path, "rb") as fh:
                data = fh.read(1000000)
        except Exception:
            return self.j({"error": "file not found"}, 404)
        if b"FLAG{" in data:
            data = dlp(data.decode("utf-8", "replace"), "traversal").encode()
        self.send(200, data, "application/octet-stream",
                  [("Content-Disposition", "attachment; filename=\"%s\"" % os.path.basename(path))])

    # ---------- sqli ----------
    def product_rows(self, sql, args=()):
        with CATL:
            rows = CATALOG.execute(sql, args).fetchall()
        return [{"id": r[0], "name": r[1], "price": r[2]} for r in rows]

    def search(self):
        saved = self.arg("saved")
        if saved:
            u = self.need_user()
            if not u:
                return
            s = q("SELECT * FROM saved_searches WHERE id = ? AND user_id = ?", (saved, u["id"]), one=True)
            if not s:
                return self.j({"error": "saved search not found"}, 404)
            sql = ("SELECT id, name, price FROM products WHERE hidden = 0 AND name LIKE '%" + s["q"] +
                   "%' ORDER BY id")
            try:
                return self.j({"saved": s["name"], "results": self.product_rows(sql)})
            except Exception:
                return self.j({"error": "search failed"}, 500)
        qv = unicodedata.normalize("NFKC", self.arg("q", ""))[:100]
        self.j({"q": qv, "results": self.product_rows(
            "SELECT id, name, price FROM products WHERE hidden = 0 AND name LIKE ? ORDER BY id", ("%" + qv + "%",))})

    def saved_create(self):
        u = self.need_user()
        if not u:
            return
        name, qv = self.p("name") or "search", self.p("q")
        if not isinstance(qv, str) or not isinstance(name, str) or len(qv) > 200 or len(name) > 40:
            return self.j({"error": "q (max 200) and name (max 40) required"}, 400)
        if re.search(r"(?i)['\"`;]|--|/\*|\b(union|select|insert|update|delete|drop|attach|pragma|or|and)\b", qv):
            audit("waf_block", field="saved.q", value=qv[:100])
            return self.j({"error": "query contains forbidden characters"}, 400)
        stored = unicodedata.normalize("NFKC", qv.replace("'", "''"))
        if q("SELECT COUNT(*) c FROM saved_searches WHERE user_id = ?", (u["id"],), one=True)["c"] >= 200:
            return self.j({"error": "too many saved searches"}, 400)
        sid = x("INSERT INTO saved_searches(user_id,name,q) VALUES(?,?,?)", (u["id"], name, stored))
        self.j({"ok": True, "id": sid, "run": "/search?saved=%d" % sid}, 201)

    def saved_list(self):
        u = self.need_user()
        if not u:
            return
        self.j([dict(r) for r in q("SELECT id, name, q FROM saved_searches WHERE user_id = ?", (u["id"],))])

    def products(self):
        self.j(self.product_rows("SELECT id, name, price FROM products WHERE hidden = 0"))

    # ---------- idor ----------
    def notes_list(self):
        u = self.need_user()
        if not u:
            return
        self.j([dict(r) for r in q("SELECT id, title FROM notes WHERE owner_id = ? ORDER BY id", (u["id"],))])

    def notes_create(self):
        u = self.need_user()
        if not u:
            return
        title, body = self.p("title") or "untitled", self.p("body") or ""
        if not isinstance(title, str) or not isinstance(body, str) or len(title) > 100 or len(body) > 5000:
            return self.j({"error": "invalid note"}, 400)
        if q("SELECT COUNT(*) c FROM notes WHERE owner_id = ?", (u["id"],), one=True)["c"] >= 300:
            return self.j({"error": "note limit reached"}, 400)
        nid = x("INSERT INTO notes(owner_id,title,body) VALUES(?,?,?)", (u["id"], title, body))
        self.j({"ok": True, "id": nid}, 201)

    def note_get(self, nid):
        u = self.need_user()
        if not u:
            return
        n = q("SELECT * FROM notes WHERE id = ? AND owner_id = ?", (int(nid), u["id"]), one=True)
        if not n:
            return self.j({"error": "not found"}, 404)
        self.j(dict(n))

    def note_share(self, nid):
        u = self.need_user()
        if not u:
            return
        n = q("SELECT * FROM notes WHERE id = ? AND owner_id = ?", (int(nid), u["id"]), one=True)
        if not n:
            return self.j({"error": "not found"}, 404)
        try:
            ttl = int(self.p("ttl", 86400))
        except (TypeError, ValueError):
            return self.j({"error": "ttl must be an integer"}, 400)
        if not 60 <= ttl <= 604800:
            return self.j({"error": "ttl must be between 60 and 604800"}, 400)
        exp = int(time.time()) + ttl
        sig = hmac.new(kv("share_key"), ("%d%d" % (n["id"], exp)).encode(), hashlib.sha256).hexdigest()[:32]
        self.j({"ok": True, "url": "/shared/%d.%d.%s" % (n["id"], exp, sig), "expires": exp})

    def shared(self, token):
        parts = token.split(".")
        if len(parts) != 3 or not parts[0].isdigit() or not parts[1].isdigit():
            return self.j({"error": "invalid link"}, 400)
        nid_s, exp_s, sig = parts
        good = hmac.new(kv("share_key"), (nid_s + exp_s).encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(good, sig):
            audit("share_bad_signature", token=token[:80])
            return self.j({"error": "invalid link"}, 403)
        if int(exp_s) < time.time():
            return self.j({"error": "link expired"}, 410)
        n = q("SELECT notes.title, notes.body, users.username FROM notes JOIN users ON users.id = notes.owner_id "
              "WHERE notes.id = ?", (int(nid_s),), one=True)
        if not n:
            return self.j({"error": "not found"}, 404)
        self.j({"title": n["title"], "body": n["body"], "shared_by": n["username"]})

    # ---------- profile / massassign ----------
    def profile_get(self):
        u = self.need_user()
        if not u:
            return
        self.j({k: u[k] for k in ("id", "username", "email", "display_name", "bio", "role", "currency", "avatar",
                                  "balance", "credits", "mfa")})

    def validate_profile_field(self, k, v):
        if not isinstance(v, str):
            return "must be a string"
        if k == "display_name" and not re.fullmatch(r"[^<>{}\x00-\x1f]{1,60}", v):
            return "invalid display_name"
        if k == "bio" and (len(v) > 300 or re.search(r"[<>{}\x00-\x08]", v)):
            return "invalid bio"
        if k == "email" and not re.fullmatch(r"[^@\s{}<>]+@[^@\s{}<>]+\.[^@\s{}<>]+", v):
            return "invalid email"
        if k == "currency" and v not in FX:
            return "unsupported currency (see /api/fx)"
        if k == "role" and v not in ("user", "admin"):
            return "invalid role"
        return None

    def profile_put(self):
        u = self.need_user()
        if not u:
            return
        data = self.params()
        allowed = ("display_name", "bio", "email", "currency")
        bad = [k for k in data if k not in allowed]
        if bad:
            audit("profile_unknown_fields", user=u["username"], fields=bad[:10])
            return self.j({"error": "unknown field(s): %s" % ", ".join(map(str, bad[:5]))}, 400)
        for k, v in data.items():
            err = self.validate_profile_field(k, v)
            if err:
                return self.j({"error": "%s: %s" % (k, err)}, 400)
        for k, v in data.items():
            x("UPDATE users SET %s = ? WHERE id = ?" % k, (v, u["id"]))
        self.j({"ok": True, "updated": sorted(data)})

    def export_profile_dict(self, u):
        return {"username": u["username"], "display_name": u["display_name"], "bio": u["bio"],
                "email": u["email"], "role": u["role"], "currency": u["currency"]}

    def canonical(self, prof):
        return "&".join("%s=%s" % (k, prof[k]) for k in sorted(prof))

    def profile_export(self):
        u = self.need_user()
        if not u:
            return
        prof = self.export_profile_dict(u)
        sig = hmac.new(kv("export_key"), self.canonical(prof).encode(), hashlib.sha256).hexdigest()
        self.j({"version": 2, "profile": prof, "sig": sig})

    def profile_import(self):
        u = self.need_user()
        if not u:
            return
        prof, sig = self.p("profile"), self.p("sig")
        if not isinstance(prof, dict) or not isinstance(sig, str) or len(prof) > 20:
            return self.j({"error": "expected {\"profile\": {...}, \"sig\": \"...\"}"}, 400)
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in prof.items()):
            return self.j({"error": "profile values must be strings"}, 400)
        sts = self.canonical(prof)
        good = hmac.new(kv("export_key"), sts.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(good, sig):
            return self.j({"error": "signature mismatch", "string_to_sign": sts}, 400)
        if prof.get("username") != u["username"]:
            return self.j({"error": "profile belongs to another user"}, 403)
        changed = []
        for k in ("display_name", "bio", "email", "role", "currency"):
            if k in prof:
                err = self.validate_profile_field(k, prof[k])
                if err:
                    return self.j({"error": "%s: %s" % (k, err)}, 400)
        for k in ("display_name", "bio", "email", "role", "currency"):
            if k in prof:
                x("UPDATE users SET %s = ? WHERE id = ?" % k, (prof[k], u["id"]))
                changed.append(k)
        audit("profile_import", user=u["username"], fields=changed)
        self.j({"ok": True, "restored": changed})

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
        if not t:
            return self.j({"error": "token required"}, 401)
        pl, err = jwt_verify(t)
        if not pl:
            return self.j({"error": err}, 401)
        if pl.get("sub") != "admin" or pl.get("role") != "admin":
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
        f = parse_multipart(self.read_body(), ctype).get("file")
        if not f or not f["filename"]:
            return self.j({"error": "file field required"}, 400)
        fn = unicodedata.normalize("NFKC", os.path.basename(f["filename"].replace("\\", "/")))
        ext = os.path.splitext(fn)[1].lower().lstrip(".")
        if ext not in ("png", "jpg", "jpeg", "gif"):
            return self.j({"error": "only png/jpg/gif allowed"}, 400)
        mime = f["type"].split(";")[0].strip().lower()
        if not re.fullmatch(r"image/[a-z0-9.+-]+", mime):
            return self.j({"error": "invalid content type"}, 400)
        data = f["data"]
        kind = image_kind(data[:32])
        if not kind or len(data) > 1024 * 1024:
            return self.j({"error": "file is not a valid image"}, 400)
        if kind != {"jpg": "jpeg"}.get(ext, ext):
            return self.j({"error": "extension does not match image type"}, 400)
        name = "%s.%s" % (uuid.uuid4().hex, ext)
        with open(os.path.join(UPLOAD_DIR, name), "wb") as fh:
            fh.write(data)
        x("UPDATE users SET avatar = ?, avatar_type = ? WHERE id = ?", (name, mime, u["id"]))
        out = {"ok": True, "url": "/uploads/" + name, "avatar": "/avatar/" + u["username"]}
        if mime in ("image/svg+xml", "text/html", "text/xml", "application/xml", "application/xhtml+xml") and \
                re.search(rb"<script|\bon[a-z]+\s*=", data, re.I):
            out["flag"] = flag("upload")
        self.j(out)

    def uploads(self, name):
        if not re.fullmatch(r"[0-9a-f]{32}\.(png|jpg|jpeg|gif)", name):
            return self.j({"error": "not found"}, 404)
        path = os.path.join(UPLOAD_DIR, name)
        if not os.path.isfile(path):
            return self.j({"error": "not found"}, 404)
        with open(path, "rb") as fh:
            data = fh.read()
        self.send(200, data, mimetypes.guess_type(name)[0] or "application/octet-stream",
                  [("Content-Security-Policy", "default-src 'none'; sandbox")])

    def avatar(self, username):
        u = get_user(username)
        if not u or not u["avatar"]:
            return self.j({"error": "no avatar"}, 404)
        with open(os.path.join(UPLOAD_DIR, u["avatar"]), "rb") as fh:
            data = fh.read()
        self.send(200, data, u["avatar_type"] or "application/octet-stream", [("Cache-Control", "max-age=60")])

    # ---------- ssti ----------
    def greeting_put(self):
        u = self.need_user()
        if not u:
            return
        tpl = self.p("template")
        if not isinstance(tpl, str) or len(tpl) > 400:
            return self.j({"error": "template must be a string up to 400 chars"}, 400)
        try:
            tpl_check(tpl)
        except TemplateError as e:
            audit("template_rejected", user=u["username"])
            return self.j({"error": str(e)}, 400)
        x("UPDATE users SET greeting = ? WHERE id = ?", (tpl, u["id"]))
        self.j({"ok": True})

    def greeting_get(self):
        u = self.user()
        if not u:
            return self.send(200, "<p>Hello guest! <a href=\"/login\">Login</a> to customise your greeting.</p>")
        ctx = {"user": Profile(u), "site": Site(), "now": time.strftime("%Y-%m-%d %H:%M")}
        try:
            text = tpl_render(unicodedata.normalize("NFKC", u["greeting"]), ctx)
        except TemplateError as e:
            return self.j({"error": "template error: %s" % e}, 400)
        except Exception as e:
            return self.j({"error": "template error: %s" % type(e).__name__}, 500)
        if self.arg("format") == "json":
            return self.j({"greeting": text})
        self.send(200, "<p>%s</p>" % html.escape(text))

    # ---------- cmdi ----------
    def ping(self):
        host = unicodedata.normalize("NFKC", self.arg("host", "")).strip()
        if not host or len(host) > 255:
            return self.j({"error": "invalid host"}, 400)
        try:
            ipaddress.ip_address(host)
            cmd = "timeout 3 getent hosts %s" % host
        except ValueError:
            if not re.fullmatch(r"(?!-)[A-Za-z0-9-]{1,63}(\.(?!-)[A-Za-z0-9-]{1,63})*\.?", host):
                audit("ping_rejected", host=host[:100])
                return self.j({"error": "invalid host"}, 400)
            cmd = "timeout 3 getent hosts %s" % shlex.quote(host)
        try:
            r = subprocess.run(cmd, shell=True, capture_output=True, timeout=6, text=True)
            out = r.stdout
        except subprocess.TimeoutExpired:
            out = ""
        lines = [ln for ln in out.splitlines() if re.match(r"^[0-9A-Fa-f:.]+\s+\S+", ln)][:20]
        self.j({"host": host, "resolved": [dlp(ln, "cmdi") for ln in lines] or None})

    # ---------- race ----------
    def coupon_redeem(self):
        u = self.need_user()
        if not u:
            return
        sk = "redeem:" + str(self._claims.get("jti"))
        if not SESSION_LIMIT.allow(sk):
            return self.j({"error": "slow down"}, 429)
        code = unicodedata.normalize("NFKC", str(self.p("code") or "")).strip().upper()
        if code != "WELCOME10":
            return self.j({"error": "invalid coupon"}, 400)
        if q("SELECT 1 FROM redemptions WHERE user_id = ? AND code = ?", (u["id"], code), one=True):
            return self.j({"error": "coupon already used"}, 409)
        time.sleep(0.4)
        x("UPDATE users SET credits = credits + 10 WHERE id = ?", (u["id"],))
        try:
            x("INSERT INTO redemptions(user_id,code,created) VALUES(?,?,?)", (u["id"], code, int(time.time())))
        except sqlite3.IntegrityError:
            return self.j({"error": "coupon already used"}, 409)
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
    def fx(self):
        self.j({"base": "USD", "rates": FX, "payment": sorted(PAYMENT_CURRENCIES)})

    def cart_view(self, u):
        c = q("SELECT currency FROM carts WHERE user_id = ?", (u["id"],), one=True)
        cur = c["currency"] if c else u["currency"]
        items, total = [], 0.0
        for r in q("SELECT product_id, qty FROM cart_items WHERE user_id = ?", (u["id"],)):
            with CATL:
                p = CATALOG.execute("SELECT id,name,price FROM products WHERE id = ?", (r["product_id"],)).fetchone()
            if p:
                items.append({"product_id": p[0], "name": p[1], "unit_usd": p[2], "qty": r["qty"]})
                total += p[2] * r["qty"]
        return items, round(total, 2), cur

    def cart_get(self):
        u = self.need_user()
        if not u:
            return
        items, total, cur = self.cart_view(u)
        self.j({"items": items, "total_usd": total, "currency": cur, "total": round(total * FX.get(cur, 1), 2),
                "balance": u["balance"]})

    def cart_add(self):
        u = self.need_user()
        if not u:
            return
        pid, qty = self.p("product_id"), self.p("qty", 1)
        try:
            pid = int(pid)
            qty = int(qty) if isinstance(qty, (int, str)) and not isinstance(qty, bool) else None
        except (TypeError, ValueError):
            qty = None
        if qty is None or not 1 <= qty <= 10:
            return self.j({"error": "qty must be an integer between 1 and 10"}, 400)
        with CATL:
            p = CATALOG.execute("SELECT id FROM products WHERE id = ? AND hidden = 0", (pid,)).fetchone()
        if not p:
            return self.j({"error": "unknown product"}, 404)
        if not q("SELECT 1 FROM carts WHERE user_id = ?", (u["id"],), one=True):
            x("INSERT INTO carts(user_id,currency) VALUES(?,?)", (u["id"], u["currency"]))
        x("INSERT OR REPLACE INTO cart_items(user_id,product_id,qty) VALUES(?,?,?)", (u["id"], pid, qty))
        self.cart_get()

    def cart_clear(self):
        u = self.need_user()
        if not u:
            return
        x("DELETE FROM cart_items WHERE user_id = ?", (u["id"],))
        x("DELETE FROM carts WHERE user_id = ?", (u["id"],))
        self.j({"ok": True})

    def checkout(self):
        u = self.need_user()
        if not u:
            return
        if u["currency"] not in PAYMENT_CURRENCIES:
            return self.j({"error": "currency %s is not supported for payment" % u["currency"]}, 400)
        items, total, cur = self.cart_view(u)
        if not items:
            return self.j({"error": "cart is empty"}, 400)
        amount = round(total * FX.get(cur, 1.0), 2)
        if amount <= 0 or amount > u["balance"]:
            return self.j({"error": "insufficient balance", "amount": amount, "balance": u["balance"]}, 402)
        x("UPDATE users SET balance = balance - ? WHERE id = ?", (amount, u["id"]))
        oid = x("INSERT INTO orders(user_id,item,total,status,address) VALUES(?,?,?,?,?)",
                (u["id"], ", ".join("%s x%d" % (i["name"], i["qty"]) for i in items), amount, "paid", ""))
        x("DELETE FROM cart_items WHERE user_id = ?", (u["id"],))
        x("DELETE FROM carts WHERE user_id = ?", (u["id"],))
        audit("checkout", user=u["username"], amount=amount, currency=cur)
        out = {"ok": True, "order_id": oid, "charged": amount, "currency": cur}
        if any(i["product_id"] == 5 for i in items):
            out["flag"] = flag("logic")
        self.j(out)

    # ---------- csrf ----------
    def lang(self):
        v = self.arg("set", "en")
        if not re.match(r"[a-z]{2}(-[A-Z]{2})?", v):
            return self.j({"error": "invalid language"}, 400)
        m = re.search(r"csrf=([^;\s]+)", v)
        if m and ("\n" in v or "\r" in v):
            x("INSERT OR IGNORE INTO planted(v) VALUES(?)", (m.group(1),))
        nxt = self.arg("next", "/")
        if not re.fullmatch(r"/[A-Za-z0-9/_-]*", nxt):
            nxt = "/"
        self.send(302, b"", headers=[("Set-Cookie", "lang=%s; Path=/; Max-Age=31536000" % v), ("Location", nxt)])

    def csrf_token(self):
        tok = secrets.token_hex(16)
        self.j({"csrf_token": tok}, headers=[("Set-Cookie", "csrf=%s; Path=/; SameSite=Lax" % tok)])

    def api_email(self):
        u = self.need_user()
        if not u:
            return
        origin = self.headers.get("Origin")
        if origin and origin != self.origin_self():
            audit("csrf_origin_mismatch", origin=origin)
            return self.j({"error": "cross-origin request blocked"}, 403)
        src = self.params() if self.command == "POST" else {k: v[0] for k, v in self.qs.items()}
        token, cookie = str(src.get("csrf_token") or ""), self.cookies().get("csrf", "")
        if not token or not cookie or not hmac.compare_digest(token, cookie):
            return self.j({"error": "invalid csrf token"}, 403)
        email = src.get("email")
        if not isinstance(email, str) or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            return self.j({"error": "invalid email"}, 400)
        x("UPDATE users SET email = ? WHERE id = ?", (email, u["id"]))
        out = {"ok": True, "email": email}
        if self.command == "GET" and q("SELECT 1 FROM planted WHERE v = ?", (cookie,), one=True):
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
        if not body or len(body) > 500000:
            return self.j({"error": "xml body required"}, 400)
        text = norm(body.decode("utf-8", "ignore"))
        if re.search(r"(?i)<!\s*(doctype|entity)|\b(system|public)\b\s*[\"']", text):
            audit("xml_waf_block", user=u["username"])
            return self.j({"error": "DTDs are not allowed"}, 400)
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
            name = it.get("name", "")[:200]
            raw = it.get("price", "0")
            try:
                price = float(raw)
            except ValueError:
                return self.j({"error": dlp("invalid price value %r for item %r" % (raw[:200], name[:50]), "xxe")}, 400)
            out.append({"name": name, "price": price})
        self.j(json.loads(dlp(json.dumps({"ok": True, "imported": out}))))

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
    ("POST", r"/login/mfa", H.login_mfa),
    ("GET", r"/pin-login/challenge", H.pin_challenge),
    ("POST", r"/pin-login", H.pin_login),
    ("POST", r"/api/2fa/setup", H.tfa_setup),
    ("POST", r"/api/2fa/enable", H.tfa_enable),
    ("POST", r"/api/2fa/disable", H.tfa_disable),
    ("GET", r"/reset", H.reset_page),
    ("POST", r"/reset/request", H.reset_request),
    ("POST", r"/reset/verify", H.reset_verify),
    ("POST", r"/reset/complete", H.reset_complete),
    ("POST", r"/api/account/reauth", H.reauth),
    ("GET", r"/session/restore", H.session_restore),
    ("GET", r"/static/app\.js", H.static_app),
    ("GET", r"/static/app\.js\.map", H.static_map),
    ("GET", r"/widgets/([a-z0-9_-]+)\.js", H.widget_js),
    ("GET", r"/api/v1/stats\.js", H.stats_js),
    ("GET", r"/api/me", H.me),
    ("GET", r"/api/me/settings", H.me_settings),
    ("OPTIONS", r"/api/me/settings", H.me_settings),
    ("GET", r"/fetch", H.fetch),
    ("GET", r"/_internal/healthcheck", H.healthcheck),
    ("GET", r"/go", H.go),
    ("GET", r"/comments", H.comments_page),
    ("POST", r"/comments", H.comments_post),
    ("GET", r"/api/files", H.files_list),
    ("POST", r"/api/files/import", H.files_import),
    ("GET", r"/download", H.download),
    ("GET", r"/search", H.search),
    ("GET", r"/api/search/saved", H.saved_list),
    ("POST", r"/api/search/saved", H.saved_create),
    ("GET", r"/api/products", H.products),
    ("GET", r"/api/notes", H.notes_list),
    ("POST", r"/api/notes", H.notes_create),
    ("GET", r"/api/notes/(\d+)", H.note_get),
    ("POST", r"/api/notes/(\d+)/share", H.note_share),
    ("GET", r"/shared/([0-9a-f.]+)", H.shared),
    ("GET", r"/api/profile", H.profile_get),
    ("PUT", r"/api/profile", H.profile_put),
    ("GET", r"/api/profile/export", H.profile_export),
    ("POST", r"/api/profile/import", H.profile_import),
    ("GET", r"/api/admin", H.admin),
    ("GET", r"/api/admin/jwt", H.admin_jwt),
    ("GET", r"/api/admin/stats", H.admin_stats),
    ("POST", r"/api/avatar", H.avatar_upload),
    ("GET", r"/uploads/([^/]+)", H.uploads),
    ("GET", r"/avatar/([a-z0-9_.-]+)", H.avatar),
    ("GET", r"/api/greeting", H.greeting_get),
    ("PUT", r"/api/greeting", H.greeting_put),
    ("GET", r"/greeting", H.greeting_get),
    ("GET", r"/ping", H.ping),
    ("POST", r"/api/coupon/redeem", H.coupon_redeem),
    ("GET", r"/api/wallet", H.wallet),
    ("GET", r"/api/fx", H.fx),
    ("GET", r"/api/cart", H.cart_get),
    ("POST", r"/api/cart", H.cart_add),
    ("DELETE", r"/api/cart", H.cart_clear),
    ("POST", r"/api/checkout", H.checkout),
    ("GET", r"/lang", H.lang),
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
            pass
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
    log("[boot] keys rotated; flags written")
    srv = ThreadingHTTPServer(("0.0.0.0", 8097), H)
    srv.daemon_threads = True
    srv.serve_forever()
