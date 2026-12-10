import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from flask import Flask, abort, redirect, render_template_string, request, send_file
from flask_wtf.csrf import CSRFProtect, generate_csrf
from werkzeug.middleware.proxy_fix import ProxyFix

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("DATABASE_PATH", str(ROOT / "afrivault.sqlite3")))
DOWNLOAD_DIR = Path(os.getenv("DOWNLOAD_DIR", str(ROOT / "private_downloads"))).resolve()
PAYSTACK_SECRET_KEY = os.getenv("PAYSTACK_SECRET_KEY", "")
PAYSTACK_WEBHOOK_SECRET = os.getenv("PAYSTACK_WEBHOOK_SECRET", "")
BASE_URL = os.getenv("BASE_URL", "http://127.0.0.1:8000").rstrip("/")
ADMIN_API_TOKEN = os.getenv("ADMIN_API_TOKEN", "")
COMMISSION_PERCENT = float(os.getenv("PLATFORM_COMMISSION_PERCENT", "20"))
if not 0 <= COMMISSION_PERCENT <= 100:
    raise RuntimeError("PLATFORM_COMMISSION_PERCENT must be between 0 and 100.")
TOKEN_TTL_HOURS = int(os.getenv("DOWNLOAD_TOKEN_TTL_HOURS", "72"))
MAX_DOWNLOADS = int(os.getenv("MAX_DOWNLOADS", "3"))
CURRENCY = "NGN"

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv("FLASK_SECRET_KEY", ""),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "true").lower() == "true",
    MAX_CONTENT_LENGTH=32 * 1024,
    WTF_CSRF_TIME_LIMIT=3600,
)
csrf = CSRFProtect(app)
# Render terminates TLS and forwards one trusted proxy hop.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)

def db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS vendors (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          business_name TEXT NOT NULL,
          email TEXT NOT NULL UNIQUE,
          subaccount_code TEXT NOT NULL UNIQUE,
          bank_name TEXT,
          account_last4 TEXT,
          active INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS products (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          vendor_id INTEGER NOT NULL REFERENCES vendors(id),
          title TEXT NOT NULL,
          description TEXT NOT NULL,
          price_ngn INTEGER NOT NULL CHECK(price_ngn > 0),
          filename TEXT NOT NULL,
          active INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS orders (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          reference TEXT NOT NULL UNIQUE,
          product_id INTEGER NOT NULL REFERENCES products(id),
          buyer_email TEXT NOT NULL,
          amount_kobo INTEGER NOT NULL,
          currency TEXT NOT NULL DEFAULT 'NGN',
          status TEXT NOT NULL DEFAULT 'pending',
          download_token_hash TEXT,
          token_expires_at TEXT,
          download_count INTEGER NOT NULL DEFAULT 0,
          max_downloads INTEGER NOT NULL DEFAULT 3,
          created_at TEXT NOT NULL,
          paid_at TEXT
        );
        CREATE TABLE IF NOT EXISTS webhook_events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          event_key TEXT NOT NULL UNIQUE,
          reference TEXT NOT NULL,
          received_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS rate_limits (
          bucket TEXT PRIMARY KEY,
          window_start INTEGER NOT NULL,
          hits INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_orders_token ON orders(download_token_hash);
        CREATE INDEX IF NOT EXISTS idx_products_active ON products(active);
        """)
init_db()

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def paystack_request(method, path, payload=None, params=None):
    if not PAYSTACK_SECRET_KEY.startswith("sk_"):
        raise RuntimeError("Paystack secret key is not configured.")
    response = requests.request(
        method, "https://api.paystack.co" + path,
        headers={"Authorization": f"Bearer {PAYSTACK_SECRET_KEY}", "Content-Type": "application/json"},
        json=payload, params=params, timeout=(5, 20)
    )
    response.raise_for_status()
    data = response.json()
    if not data.get("status"):
        raise RuntimeError(data.get("message", "Paystack request failed"))
    return data["data"]

def valid_webhook_signature(raw_body):
    modern = request.headers.get("Paystack-Signature", "")
    if modern and PAYSTACK_WEBHOOK_SECRET:
        fields = {}
        for item in modern.split(","):
            if "=" in item:
                key, value = item.split("=", 1)
                fields.setdefault(key.strip(), []).append(value.strip())
        timestamps = fields.get("t", [])
        if len(timestamps) != 1 or not timestamps[0].isdigit():
            return False
        timestamp = int(timestamps[0])
        if abs(int(time.time()) - timestamp) > 300:
            return False
        signed = str(timestamp).encode() + b"." + raw_body
        expected = hmac.new(PAYSTACK_WEBHOOK_SECRET.encode(), signed, hashlib.sha512).hexdigest()
        for item in fields.get("v1", []):
            signature = item.split(":", 1)[-1]
            if re.fullmatch(r"[0-9a-f]{128}", signature) and hmac.compare_digest(signature, expected):
                return True
        return False
    legacy = request.headers.get("x-paystack-signature", "")
    if not PAYSTACK_SECRET_KEY or not re.fullmatch(r"[0-9a-f]{128}", legacy):
        return False
    expected = hmac.new(PAYSTACK_SECRET_KEY.encode(), raw_body, hashlib.sha512).hexdigest()
    return hmac.compare_digest(legacy, expected)

def admin_required():
    supplied = request.headers.get("X-Admin-Token", "")
    if not ADMIN_API_TOKEN or not hmac.compare_digest(supplied, ADMIN_API_TOKEN):
        abort(401)

def rate_limit(name, limit, seconds):
    ip = request.remote_addr or "unknown"
    bucket = hashlib.sha256(f"{name}:{ip}".encode()).hexdigest()
    now = int(time.time())
    with db() as c:
        row = c.execute("SELECT window_start,hits FROM rate_limits WHERE bucket=?", (bucket,)).fetchone()
        if not row or now - row["window_start"] >= seconds:
            c.execute("INSERT OR REPLACE INTO rate_limits(bucket,window_start,hits) VALUES(?,?,1)", (bucket, now))
            return
        if row["hits"] >= limit:
            abort(429)
        c.execute("UPDATE rate_limits SET hits=hits+1 WHERE bucket=?", (bucket,))

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self' https://checkout.paystack.com; frame-ancestors 'none'; base-uri 'self'"
    response.headers["Cache-Control"] = "no-store" if request.path.startswith(("/download/", "/checkout", "/verify/")) else "public, max-age=60"
    return response

HOME = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AfriVault Marketplace</title>
<style>body{font:16px system-ui;background:#f6f8f5;color:#14251c;margin:0}.wrap{max-width:850px;margin:35px auto;padding:18px}.card{background:white;border:1px solid #e1e9e2;border-radius:16px;padding:22px;margin:14px 0}button{background:#087f5b;color:white;border:0;border-radius:9px;padding:11px 16px;font-weight:700}input{padding:10px;border:1px solid #ccd8cf;border-radius:8px;max-width:100%}.muted{color:#617268}</style>
<div class="wrap"><h1>AfriVault</h1><p class="muted">Practical digital products for African builders and creators.</p>
{% for p in products %}<article class="card"><h2>{{p.title}}</h2><p>{{p.description}}</p><strong>₦{{"{:,}".format(p.price_ngn)}}</strong>
<form method="post" action="/checkout"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="product_id" value="{{p.id}}"><p><input type="email" name="email" placeholder="Your email" required maxlength="254"></p><button>Buy securely</button></form></article>{% else %}<p>No products are published yet. Products will appear after their files pass validation.</p>{% endfor %}</div></html>"""

@app.get("/")
def home():
    products = []
    with db() as c:
        products = c.execute("SELECT id,title,description,price_ngn FROM products WHERE active=1 ORDER BY id DESC").fetchall()
    return render_template_string(HOME, products=products, csrf_token=generate_csrf)

@app.post("/checkout")
def checkout():
    rate_limit("checkout", 8, 60)
    product_id = request.form.get("product_id", type=int)
    email = request.form.get("email", "").strip().lower()
    if not product_id or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 254:
        abort(400)
    with db() as c:
        product = c.execute("""SELECT p.*,v.subaccount_code,v.active AS vendor_active
          FROM products p JOIN vendors v ON v.id=p.vendor_id
          WHERE p.id=? AND p.active=1 AND v.active=1""", (product_id,)).fetchone()
        if not product:
            abort(404)
        reference = "AFR_" + secrets.token_hex(12).upper()
        amount_kobo = int(product["price_ngn"]) * 100
        c.execute("""INSERT INTO orders(reference,product_id,buyer_email,amount_kobo,currency,status,max_downloads,created_at)
          VALUES(?,?,?,?,?,'pending',?,?)""",
          (reference, product_id, email, amount_kobo, CURRENCY, MAX_DOWNLOADS, now_iso()))
    payload = {"email": email, "amount": amount_kobo, "currency": CURRENCY,
               "reference": reference, "callback_url": f"{BASE_URL}/verify/{reference}",
               "metadata": {"order_reference": reference, "product_id": product_id}}
    payload["subaccount"] = product["subaccount_code"]
    payload["bearer"] = "account"
    try:
        result = paystack_request("POST", "/transaction/initialize", payload)
    except Exception:
        with db() as c:
            c.execute("UPDATE orders SET status='initialization_failed' WHERE reference=? AND status='pending'", (reference,))
        app.logger.exception("Paystack initialization failed")
        abort(502)
    return redirect(result["authorization_url"], code=303)

def verify_reference(reference):
    if not re.fullmatch(r"AFR_[A-F0-9]{24}", reference):
        abort(404)
    data = paystack_request("GET", f"/transaction/verify/{reference}")
    with db() as c:
        order = c.execute("SELECT * FROM orders WHERE reference=?", (reference,)).fetchone()
        if not order:
            abort(404)
        if (data.get("status") != "success" or data.get("reference") != reference
            or int(data.get("amount", -1)) != order["amount_kobo"]
            or data.get("currency") != order["currency"]):
            abort(402, "Payment could not be verified.")
        c.execute("UPDATE orders SET status='paid',paid_at=COALESCE(paid_at,?) WHERE reference=? AND status IN ('pending','paid')",
                  (now_iso(), reference))
    return order

@app.get("/verify/<reference>")
def verify(reference):
    rate_limit("verify", 20, 60)
    try:
        verify_reference(reference)
    except requests.RequestException:
        abort(503)
    raw = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw.encode()).hexdigest()
    expiry = (datetime.now(timezone.utc) + timedelta(hours=TOKEN_TTL_HOURS)).isoformat()
    with db() as c:
        c.execute("""UPDATE orders SET download_token_hash=?,token_expires_at=?,download_count=0
          WHERE reference=? AND status='paid'""", (token_hash, expiry, reference))
    return f"""<!doctype html><meta name="viewport" content="width=device-width"><title>AfriVault order</title>
    <h1>Payment verified</h1><p>Your secure download link is ready. It expires in {TOKEN_TTL_HOURS} hours and allows up to {MAX_DOWNLOADS} downloads.</p>
    <p><a href="/download/{raw}">Download your purchase</a></p>"""

@app.post("/webhook/paystack")
@csrf.exempt
def paystack_webhook():
    raw_body = request.get_data(cache=False)
    if not valid_webhook_signature(raw_body):
        abort(401)
    try:
        event = request.get_json(force=True)
    except Exception:
        abort(400)
    if event.get("event") != "charge.success":
        return "", 200
    data = event.get("data") or {}
    reference = data.get("reference", "")
    if not re.fullmatch(r"AFR_[A-F0-9]{24}", reference):
        abort(400)
    event_key = f"charge.success:{reference}"
    with db() as c:
        order = c.execute("SELECT * FROM orders WHERE reference=?", (reference,)).fetchone()
        if not order:
            abort(404)
        if int(data.get("amount", -1)) != order["amount_kobo"] or data.get("currency") != order["currency"]:
            abort(400)
        try:
            c.execute("INSERT INTO webhook_events(event_key,reference,received_at) VALUES(?,?,?)",
                      (event_key, reference, now_iso()))
        except sqlite3.IntegrityError:
            return "", 200
        c.execute("UPDATE orders SET status='paid',paid_at=COALESCE(paid_at,?) WHERE reference=?",
                  (now_iso(), reference))
    return "", 200

@app.get("/download/<token>")
def download(token):
    rate_limit("download", 20, 60)
    if not re.fullmatch(r"[A-Za-z0-9_-]{40,60}", token):
        abort(404)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db() as c:
        row = c.execute("""SELECT o.id,o.download_count,o.max_downloads,o.token_expires_at,p.filename
          FROM orders o JOIN products p ON p.id=o.product_id
          WHERE o.download_token_hash=? AND o.status='paid' AND p.active=1""", (token_hash,)).fetchone()
        if not row:
            abort(404)
        expiry = datetime.fromisoformat(row["token_expires_at"])
        if expiry < datetime.now(timezone.utc) or row["download_count"] >= row["max_downloads"]:
            abort(410)
        filename = Path(row["filename"]).name
        if filename != row["filename"] or filename in ("", ".", ".."):
            abort(404)
        path = (DOWNLOAD_DIR / filename).resolve()
        if path.parent != DOWNLOAD_DIR or not path.is_file() or path.stat().st_size == 0:
            abort(404)
        claimed = c.execute("""UPDATE orders SET download_count=download_count+1
          WHERE id=? AND download_count<max_downloads AND token_expires_at>?""",
          (row["id"], now_iso()))
        if claimed.rowcount != 1:
            abort(410)
    return send_file(path, as_attachment=True, download_name=filename, mimetype="application/zip", max_age=0)

@app.post("/api/vendors")
@csrf.exempt
def create_vendor():
    admin_required()
    body = request.get_json(silent=True) or {}
    business = str(body.get("business_name", "")).strip()
    email = str(body.get("email", "")).strip().lower()
    bank_code = str(body.get("bank_code", "")).strip()
    account_number = str(body.get("account_number", "")).strip()
    confirmed_name = str(body.get("confirmed_account_name", "")).strip()
    if not business or len(business) > 120 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        abort(400)
    if not re.fullmatch(r"\d{3}", bank_code) or not re.fullmatch(r"\d{10}", account_number):
        abort(400)
    with db() as c:\n        if c.execute("SELECT 1 FROM vendors WHERE email=?", (email,)).fetchone():\n            return {"error": "A vendor with this email already exists."}, 409\n    resolved = paystack_request("GET", "/bank/resolve", params={"account_number": account_number, "bank_code": bank_code})
    actual_name = str(resolved.get("account_name", "")).strip()
    if not actual_name or actual_name.casefold() != confirmed_name.casefold():
        return {"error": "Bank account name confirmation does not match.", "resolved_account_name": actual_name}, 422
    sub = paystack_request("POST", "/subaccount", {
        "business_name": business, "settlement_bank": bank_code,
        "account_number": account_number, "percentage_charge": COMMISSION_PERCENT,
        "primary_contact_email": email
    })
    code = sub.get("subaccount_code")
    if not code:
        abort(502)
    with db() as c:
        cur = c.execute("""INSERT INTO vendors(business_name,email,subaccount_code,bank_name,account_last4,created_at)
          VALUES(?,?,?,?,?,?)""", (business,email,code,resolved.get("bank_name"),account_number[-4:],now_iso()))
        vendor_id = cur.lastrowid
    return {"vendor_id": vendor_id, "subaccount_code": code, "business_name": business,
            "verified_account_name": actual_name, "commission_percent": COMMISSION_PERCENT}, 201

@app.post("/api/products")
@csrf.exempt
def create_product():
    admin_required()
    body = request.get_json(silent=True) or {}
    vendor_id = body.get("vendor_id")
    title = str(body.get("title", "")).strip()
    description = str(body.get("description", "")).strip()
    filename = str(body.get("filename", "")).strip()
    price = body.get("price_ngn")
    if not isinstance(vendor_id, int) or not title or len(title)>140 or not description or len(description)>2000:
        abort(400)
    if not isinstance(price, int) or price < 100 or price > 100000000:
        abort(400)
    if Path(filename).name != filename or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.zip", filename):
        abort(400)
    path = (DOWNLOAD_DIR / filename).resolve()
    if path.parent != DOWNLOAD_DIR or not path.is_file() or path.stat().st_size == 0:
        return {"error": "Product archive must exist in private storage and be non-empty."}, 422
    with db() as c:
        cur = c.execute("""INSERT INTO products(vendor_id,title,description,price_ngn,filename,created_at)
          SELECT id,?,?,?,?,? FROM vendors WHERE id=? AND active=1""",
          (title,description,price,filename,now_iso(),vendor_id))
        if cur.rowcount != 1:
            abort(404)
        product_id = cur.lastrowid
    return {"product_id": product_id, "status": "draft-ready"}, 201

@app.get("/health")
def health():
    return {"status": "ok", "database": DB_PATH.exists(), "paystack_configured": bool(PAYSTACK_SECRET_KEY)}

@app.errorhandler(400)
@app.errorhandler(401)
@app.errorhandler(402)
@app.errorhandler(404)
@app.errorhandler(410)
@app.errorhandler(429)
@app.errorhandler(502)
@app.errorhandler(503)
def http_error(error):
    return {"error": getattr(error, "description", "Request failed")}, error.code

if __name__ == "__main__":
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("FLASK_SECRET_KEY must be set.")
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
