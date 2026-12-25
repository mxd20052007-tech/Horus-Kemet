import hashlib
import hmac
import html
import json
import os
import secrets
import string
import time
from urllib.parse import parse_qs, quote, urlparse
from js import Object, Response, fetch
from pyodide.ffi import to_js
from workers import WorkerEntrypoint

PLANS = {
    "individual": {"name_ar": "باقة الحماية الشخصية (Individual)", "price_usd": 150, "price_egp": 3500, "days": 365},
    "business": {"name_ar": "باقة الشركات والأعمال (Business Shield)", "price_usd": 950, "price_egp": 25000, "days": 365},
    "enterprise": {"name_ar": "باقة المؤسسات الكبرى (Enterprise Defense)", "price_usd": 3200, "price_egp": 85000, "days": 365},
}

TRANSLATIONS = {
    "ar": {
        "dir": "rtl",
        "badge": "🛡️ الدرع السحابي العالمي لحماية المؤسسات والأفراد",
        "subtitle": "منظومة أمن سيبراني سحابية متكاملة لحماية الشركات والمؤسسات والأفراد في جميع أنحاء العالم؛ توفر مراقبة استباقية، فحصًا فوريًا للثغرات والروابط، واشتراكًا سنويًا مؤمّنًا.",
        "cta_sub": "اشترك سنويًا وابدأ الحماية فورًا",
        "cta_login": "لدي حساب بالفعل — تسجيل الدخول",
        "status": "نواة الحماية نشطة وتعمل بلغة Python 100% على سحابة Cloudflare العالمية",
    },
    "en": {
        "dir": "ltr",
        "badge": "🛡️ Global Cloud Cyber Defense for Enterprises & Individuals",
        "subtitle": "A comprehensive cloud cybersecurity platform protecting companies, institutions, and individuals worldwide with proactive monitoring, instant vulnerability auditing, and annual encrypted protection.",
        "cta_sub": "Subscribe Annually & Activate Shield",
        "cta_login": "Already have an account — Sign In",
        "status": "Protection core active — 100% Python on Cloudflare Global Edge",
    },
    "fr": {
        "dir": "ltr",
        "badge": "🛡️ Bouclier Cloud Mondial pour Entreprises et Particuliers",
        "subtitle": "Plateforme mondiale de cybersécurité cloud protégeant les entreprises et les particuliers avec audit instantané et surveillance proactive.",
        "cta_sub": "S'abonner annuellement",
        "cta_login": "Connexion au compte",
        "status": "Noyau de protection actif — 100% Python sur Cloudflare",
    },
    "es": {
        "dir": "ltr",
        "badge": "🛡️ Escudo Cibernético Global en la Nube",
        "subtitle": "Plataforma global de ciberseguridad en la nube que protege empresas e individuos con auditoría instantánea y monitoreo continuo.",
        "cta_sub": "Suscribirse anualmente",
        "cta_login": "Iniciar sesión",
        "status": "Núcleo activo — 100% Python en Cloudflare Global",
    },
}

def to_py_obj(val):
    if val is None:
        return None
    if hasattr(val, "to_py"):
        return val.to_py()
    return val

def get_env_var(env, name: str, default: str = "") -> str:
    val = getattr(env, name, None) if env else None
    return str(val) if val is not None else os.environ.get(name, default)

def get_secret_key(env) -> bytes:
    return get_env_var(env, "SESSION_SECRET", "horus-kemet-default-secret-key").encode("utf-8")

def get_cookie(request, name: str) -> str | None:
    cookie_header = str(request.headers.get("cookie") or "")
    for part in cookie_header.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip() == name:
                return v.strip()
    return None

def detect_lang(request, query_lang: str | None = None) -> str:
    if query_lang and query_lang in TRANSLATIONS:
        return query_lang
    accept = str(request.headers.get("accept-language") or "ar").lower()
    for code in ("ar", "en", "fr", "es"):
        if accept.startswith(code):
            return code
    return "en"

def generate_strong_password(length: int = 10) -> str:
    alphabet = string.ascii_letters + string.digits
    random_part = "".join(secrets.choice(alphabet) for _ in range(length))
    return f"HK-{random_part}"

def hash_password(password: str, salt: str | None = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_val.encode("utf-8"), 100_000)
    return f"{salt_val}${dk.hex()}"

def verify_password(password: str, stored_hash: str) -> bool:
    if "$" not in stored_hash:
        return False
    salt_val, _ = stored_hash.split("$", 1)
    return hmac.compare_digest(hash_password(password, salt_val), stored_hash)

def create_session_token(identifier: str, role: str, name: str, secret: bytes) -> str:
    expires = int(time.time()) + 86400
    safe_name = name.replace("|", " ")
    payload = f"{identifier}|{role}|{safe_name}|{expires}"
    sig = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"

def verify_session_token(token: str | None, secret: bytes) -> dict | None:
    if not token:
        return None
    parts = token.split("|")
    if len(parts) != 5:
        return None
    identifier, role, name, expires_str, sig = parts
    if not expires_str.isdigit() or int(expires_str) < int(time.time()):
        return None
    payload = f"{identifier}|{role}|{name}|{expires_str}"
    expected_sig = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    return {"identifier": identifier, "role": role, "name": name}

def html_response(body: str, status: int = 200):
    opts = to_js(
        {"status": status, "headers": {"Content-Type": "text/html; charset=utf-8"}},
        dict_converter=Object.fromEntries,
    )
    return Response.new(body, opts)

def json_response(data: dict, status: int = 200):
    opts = to_js(
        {"status": status, "headers": {"Content-Type": "application/json; charset=utf-8"}},
        dict_converter=Object.fromEntries,
    )
    return Response.new(json.dumps(data, ensure_ascii=False), opts)

def redirect_response(location: str, cookie: str | None = None):
    headers = {"Location": location}
    if cookie:
        headers["Set-Cookie"] = cookie
    opts = to_js({"status": 303, "headers": headers}, dict_converter=Object.fromEntries)
    return Response.new("", opts)

async def ensure_db(db) -> None:
    await db.prepare(
        """
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_type TEXT NOT NULL,
            plan_key TEXT NOT NULL DEFAULT 'individual',
            country TEXT NOT NULL DEFAULT 'Global',
            payment_method TEXT NOT NULL DEFAULT 'card',
            payment_ref TEXT NOT NULL DEFAULT '',
            payment_status TEXT NOT NULL DEFAULT 'active',
            expires_at INTEGER NOT NULL DEFAULT 0,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            reset_token TEXT,
            reset_expires INTEGER DEFAULT 0,
            created_at INTEGER NOT NULL
        )
        """
    ).run()
    await db.prepare(
        """
        CREATE TABLE IF NOT EXISTS security_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_email TEXT NOT NULL,
            target_url TEXT NOT NULL,
            score INTEGER NOT NULL,
            summary TEXT NOT NULL,
            scanned_at INTEGER NOT NULL
        )
        """
    ).run()

async def send_recovery_email(env, to_email: str, name: str, reset_link: str) -> bool:
    api_key = get_env_var(env, "RESEND_API_KEY", "")
    from_email = get_env_var(env, "SENDER_EMAIL", "Horus Kemet <onboarding@resend.dev>")
    if not api_key:
        return False
    safe_name = html.escape(name)
    html_body = f"""
    <div dir="rtl" style="font-family: sans-serif; padding: 20px; background: #0f172a; color: #f8fafc; border-radius: 12px;">
        <h2 style="color: #fbbf24;">Horus Kemet | استعادة الوصول للحساب</h2>
        <p>مرحبًا <strong>{safe_name}</strong>،</p>
        <p>تلقينا طلبًا لاستعادة كلمة المرور الخاصة بحسابك السنوي في منظومة <strong>Horus Kemet</strong>.</p>
        <p style="margin: 24px 0;">
            <a href="{reset_link}" style="background: #d97706; color: #fff; padding: 12px 24px; text-decoration: none; border-radius: 8px; font-weight: bold;">
                تعيين كلمة مرور جديدة
            </a>
        </p>
        <p style="font-size: 12px; color: #94a3b8;">هذا الرابط صالح لمدة ساعة واحدة فقط.</p>
    </div>
    """
    opts = to_js(
        {
            "method": "POST",
            "headers": {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            "body": json.dumps({"from": from_email, "to": [to_email], "subject": "استعادة حسابك في Horus Kemet", "html": html_body}),
        },
        dict_converter=Object.fromEntries,
    )
    resp = await fetch("https://resend.com", opts)
    return int(resp.status) in (200, 201)

async def run_security_audit(raw_url: str) -> tuple[int, str, str]:
    cleaned = raw_url.strip()
    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"
    parsed = urlparse(cleaned)
    if not parsed.netloc or "." not in parsed.netloc:
        raise ValueError("رابط الموقع غير صالح")

    opts = to_js(
        {
            "method": "GET",
            "headers": {"User-Agent": "HorusKemet-CloudShield/1.0"},
            "redirect": "follow",
        },
        dict_converter=Object.fromEntries,
    )
    resp = await fetch(cleaned, opts)
    final_url = str(resp.url)
    raw_headers = to_py_obj(resp.headers)
    if isinstance(raw_headers, dict):
        headers = {str(k).lower(): str(v) for k, v in raw_headers.items()}
    else:
        headers = {}
        for item in raw_headers or []:
            if len(item) == 2:
                headers[str(item[0]).lower()] = str(item[1])

    score = 0
    checks = []

    if final_url.startswith("https://"):
        score += 30
        checks.append("✅ تشفير SSL/HTTPS مفعل (30/30)")
    else:
        checks.append("❌ الموقع لا يستخدم HTTPS الآمن (0/30)")

    security_headers = [
        ("strict-transport-security", "حماية HSTS ضد خفض التشفير", 20),
        ("content-security-policy", "سياسة أمان المحتوى CSP", 20),
        ("x-frame-options", "الحماية من اختطاف النقرات Clickjacking", 15),
        ("x-content-type-options", "منع تخمين نوع الملفات MIME", 15),
    ]
    for h_key, label, points in security_headers:
        if h_key in headers:
            score += points
            checks.append(f"✅ {label} ({points}/{points})")
        else:
            checks.append(f"⚠️ مفقود: {label} (0/{points})")

    summary = f"درجة الأمان: {score}% | رمز الاستجابة: {int(resp.status)}"
    details_html = "<br>".join(checks)
    return score, summary, details_html

def base_layout(title: str, content: str, lang: str = "ar", wide: bool = False) -> str:
    max_w = "960px" if wide else "780px"
    direction = TRANSLATIONS.get(lang, TRANSLATIONS["ar"])["dir"]
    return f"""<!DOCTYPE html>
<html lang="{lang}" dir="{direction}" translate="yes">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="google" content="translate">
    <title>{title} | Horus Kemet</title>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; font-family: system-ui, -apple-system, sans-serif; }}
        body {{
            background: radial-gradient(circle at top, #131c31 0%, #070a12 100%);
            color: #f8fafc;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 20px;
        }}
        .card {{
            max-width: {max_w};
            width: 100%;
            background: rgba(15, 23, 42, 0.92);
            border: 1px solid rgba(212, 175, 55, 0.35);
            border-radius: 20px;
            padding: 36px 28px;
            box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.75);
        }}
        .auth-card {{ max-width: 520px; }}
        .center {{ text-align: center; }}
        .lang-bar {{
            display: flex;
            justify-content: center;
            gap: 8px;
            flex-wrap: wrap;
            margin-bottom: 18px;
        }}
        .lang-bar a {{
            color: #cbd5e1;
            text-decoration: none;
            font-size: 0.8rem;
            padding: 4px 10px;
            border-radius: 999px;
            border: 1px solid rgba(148, 163, 184, 0.25);
        }}
        .lang-bar a.active {{
            border-color: #fbbf24;
            color: #fbbf24;
            background: rgba(212, 175, 55, 0.12);
        }}
        .badge {{
            display: inline-block;
            background: rgba(212, 175, 55, 0.12);
            color: #fbbf24;
            padding: 6px 16px;
            border-radius: 999px;
            font-size: 0.85rem;
            font-weight: 600;
            margin-bottom: 14px;
            border: 1px solid rgba(212, 175, 55, 0.35);
        }}
        h1 {{ font-size: 2.35rem; color: #ffffff; margin-bottom: 12px; }}
        h2 {{ font-size: 1.55rem; color: #ffffff; margin-bottom: 8px; }}
        h3 {{ font-size: 1.1rem; color: #fbbf24; margin-bottom: 10px; }}
        .subtitle {{ font-size: 1rem; line-height: 1.7; color: #cbd5e1; margin-bottom: 22px; }}
        .pillars {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
            gap: 14px;
            margin-bottom: 24px;
        }}
        .pillar, .panel {{
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid rgba(148, 163, 184, 0.15);
            border-radius: 14px;
            padding: 18px;
            margin-bottom: 16px;
        }}
        .price-tag {{ font-size: 1.35rem; font-weight: 800; color: #ffffff; margin: 8px 0; }}
        .price-sub {{ font-size: 0.85rem; color: #34d399; margin-bottom: 8px; }}
        .wallet-notice {{
            background: rgba(212, 175, 55, 0.1);
            border: 1px solid rgba(212, 175, 55, 0.35);
            color: #fde68a;
            padding: 12px;
            border-radius: 10px;
            font-size: 0.88rem;
            margin-bottom: 16px;
            line-height: 1.6;
        }}
        .btn {{
            display: inline-block;
            width: 100%;
            background: linear-gradient(135deg, #d97706 0%, #b45309 100%);
            color: #fff;
            text-decoration: none;
            padding: 13px 24px;
            border-radius: 10px;
            font-weight: 700;
            font-size: 1rem;
            border: none;
            cursor: pointer;
            text-align: center;
        }}
        .btn-outline {{
            background: transparent;
            border: 1px solid rgba(212, 175, 55, 0.4);
            color: #fbbf24;
            margin-top: 12px;
        }}
        .btn-sm {{ width: auto; padding: 8px 16px; font-size: 0.88rem; margin-top: 0; }}
        .form-group {{ margin-bottom: 14px; }}
        .inline-form {{ display: flex; gap: 10px; flex-wrap: wrap; }}
        .inline-form input {{ flex: 1; min-width: 220px; }}
        .inline-form button {{ width: auto; }}
        label {{ display: block; color: #cbd5e1; font-size: 0.88rem; margin-bottom: 6px; }}
        input, select {{
            width: 100%;
            padding: 12px 14px;
            border-radius: 10px;
            border: 1px solid rgba(148, 163, 184, 0.25);
            background: rgba(2, 6, 23, 0.8);
            color: #fff;
            font-size: 0.98rem;
        }}
        input:focus, select:focus {{ outline: none; border-color: #fbbf24; }}
        .alert-error {{
            background: rgba(239, 68, 68, 0.12);
            border: 1px solid rgba(239, 68, 68, 0.35);
            color: #fca5a5;
            padding: 12px;
            border-radius: 10px;
            margin-bottom: 18px;
            font-size: 0.9rem;
            text-align: center;
        }}
        .alert-success {{
            background: rgba(16, 185, 129, 0.12);
            border: 1px solid rgba(16, 185, 129, 0.35);
            color: #6ee7b7;
            padding: 14px;
            border-radius: 10px;
            margin-bottom: 18px;
            font-size: 0.95rem;
            line-height: 1.7;
        }}
        .pass-box {{
            background: #020617;
            border: 1px dashed #fbbf24;
            color: #fbbf24;
            padding: 8px 16px;
            border-radius: 8px;
            font-family: monospace;
            font-size: 1.15rem;
            margin-top: 8px;
            display: inline-block;
            letter-spacing: 1px;
        }}
        .top-bar {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
            border-bottom: 1px solid rgba(148, 163, 184, 0.15);
            padding-bottom: 16px;
            margin-bottom: 20px;
        }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.88rem; }}
        th, td {{ padding: 10px; border-bottom: 1px solid rgba(148, 163, 184, 0.15); }}
        th {{ color: #fbbf24; font-weight: 600; }}
        .score-pill {{
            display: inline-block;
            padding: 3px 10px;
            border-radius: 999px;
            font-weight: 700;
            font-size: 0.82rem;
            background: rgba(212, 175, 55, 0.15);
            color: #fbbf24;
        }}
        .links-row {{ display: flex; justify-content: space-between; margin-top: 16px; font-size: 0.9rem; }}
        .links-row a {{ color: #fbbf24; text-decoration: none; }}
        .status-bar {{
            background: rgba(16, 185, 129, 0.08);
            border: 1px solid rgba(16, 185, 129, 0.25);
            color: #34d399;
            padding: 10px 16px;
            border-radius: 10px;
            font-size: 0.86rem;
            margin-top: 18px;
            text-align: center;
        }}
    </style>
</head>
<body>
    {content}
</body>
</html>"""

def lang_switcher_html(current_lang: str, path: str = "/") -> str:
    langs = [("ar", "العربية"), ("en", "English"), ("fr", "Français"), ("es", "Español")]
    links = "".join(
        f'<a href="{path}?lang={code}" class="{"active" if code == current_lang else ""}">{label}</a>'
        for code, label in langs
    )
    return f'<div class="lang-bar">{links}</div>'

async def parse_form(request) -> dict:
    raw = str(await request.text())
    parsed = parse_qs(raw, keep_blank_values=True)
    return {k: v[0] if v else "" for k, v in parsed.items()}

class Default(WorkerEntrypoint):
    async def fetch(self, request):
        try:
            parsed_url = urlparse(str(request.url))
            path = parsed_url.path
            query = {k: v[0] if v else "" for k, v in parse_qs(parsed_url.query).items()}
            method = str(request.method).upper()
            secret = get_secret_key(self.env)
            cur_lang = detect_lang(request, query.get("lang"))

            if path == "/api/status":
                return json_response({"system": "Horus Kemet", "status": "online", "language": "100% Python", "global": True})

            if path == "/":
                t = TRANSLATIONS[cur_lang]
                content = f"""
                <div class="card center">
                    {lang_switcher_html(cur_lang, "/")}
                    <div class="badge">{t['badge']}</div>
                    <h1>Horus Kemet</h1>
                    <p class="subtitle">{t['subtitle']}</p>
                    <div class="pillars">
                        <div class="pillar">
                            <h3>باقة الأفراد (Individual)</h3>
                            <div class="price-tag">$150 / سنة</div>
                            <div class="price-sub">3,500 ج.م سنويًا</div>
                            <p style="color:#94a3b8; font-size:0.85rem;">حماية وفحص مستمر لموقعك الشخصي وتقارير أمان فورية.</p>
                        </div>
                        <div class="pillar">
                            <h3>باقة الشركات (Business)</h3>
                            <div class="price-tag">$950 / سنة</div>
                            <div class="price-sub">25,000 ج.م سنويًا</div>
                            <p style="color:#94a3b8; font-size:0.85rem;">درع متكامل حتى 5 نطاقات للشركات مع سجل مراقبة كامل.</p>
                        </div>
                        <div class="pillar">
                            <h3>المؤسسات الكبرى (Enterprise)</h3>
                            <div class="price-tag">$3,200 / سنة</div>
                            <div class="price-sub">85,000 ج.م سنويًا</div>
                            <p style="color:#94a3b8; font-size:0.85rem;">حماية غير محدودة للنطاقات وأولوية قصوى للمؤسسات الكبرى.</p>
                        </div>
                    </div>
                    <a href="/register?lang={cur_lang}" class="btn">{t['cta_sub']}</a>
                    <a href="/login?lang={cur_lang}" class="btn btn-outline">{t['cta_login']}</a>
                    <div class="status-bar">● {t['status']}</div>
                </div>
                """
                return html_response(base_layout("Global Cloud Cyber Defense", content, lang=cur_lang))

            if path == "/register" and method == "GET":
                if verify_session_token(get_cookie(request, "hk_session"), secret):
                    return redirect_response("/dashboard")
                error = query.get("error", "")
                err_html = f'<div class="alert-error">{html.escape(error)}</div>' if error else ""
                merchant_wallet = get_env_var(self.env, "MERCHANT_WALLET", "")
                wallet_info = (
                    f'<div class="wallet-notice">💳 <strong>رقم المحفظة الإلكترونية المعتمد للتحويل:</strong> <span style="font-family:monospace; font-size:1.05rem;">{html.escape(merchant_wallet)}</span><br>يرجى تحويل قيمة الباقة ثم إدخال رقم العملية أدناه للتفعيل الفوري.</div>'
                    if merchant_wallet
                    else ""
                )
                content = f"""
                <div class="card auth-card">
                    {lang_switcher_html(cur_lang, "/register")}
                    <div class="center">
                        <div class="badge">🌍 اشتراك سنوي عالمي — جميع الدول والعملات</div>
                        <h2>تفعيل حماية Horus Kemet</h2>
                        <p class="subtitle">يدعم الدفع بجميع المحافظ الإلكترونية والبطاقات البنكية حول العالم وتوليد كلمة المرور السنوية تلقائيًا</p>
                    </div>
                    {err_html}
                    {wallet_info}
                    <form method="post" action="/register">
                        <div class="form-group">
                            <label>اختر الباقة السنوية (Annual Plan)</label>
                            <select name="plan_key" required>
                                <option value="individual">باقة الأفراد — $150 / سنويًا (3,500 ج.م)</option>
                                <option value="business">باقة الشركات — $950 / سنويًا (25,000 ج.م)</option>
                                <option value="enterprise">باقة المؤسسات الكبرى — $3,200 / سنويًا (85,000 ج.م)</option>
                            </select>
                        </div>
                        <div class="form-group">
                            <label>الدولة / المنطقة (Country)</label>
                            <select name="country" required>
                                <option value="Egypt">مصر (Egypt)</option>
                                <option value="Saudi Arabia">السعودية (Saudi Arabia)</option>
                                <option value="UAE">الإمارات (UAE)</option>
                                <option value="Kuwait">الكويت (Kuwait)</option>
                                <option value="Qatar">قطر (Qatar)</option>
                                <option value="USA">الولايات المتحدة (United States)</option>
                                <option value="UK">المملكة المتحدة (United Kingdom)</option>
                                <option value="Europe">الاتحاد الأوروبي (Europe)</option>
                                <option value="Global">دولة أخرى حول العالم (Other Global)</option>
                            </select>
                        </div>
                        <div class="form-group">
                            <label>وسيلة الدفع (Payment Method)</label>
                            <select name="payment_method" required>
                                <option value="e_wallet">محفظة إلكترونية (Vodafone Cash / Orange / Etisalat / WE / Wallets)</option>
                                <option value="visa_mastercard">بطاقة بنكية دولية (Visa / Mastercard / Debit & Credit)</option>
                                <option value="apple_google_pay">Apple Pay / Google Pay</option>
                            </select>
                        </div>
                        <div class="form-group">
                            <label>رقم مرجع التحويل / المحفظة المحوّل منها</label>
                            <input type="text" name="payment_ref" placeholder="أدخل رقم العملية أو رقم هاتفك المحوّل منه">
                        </div>
                        <div class="form-group">
                            <label>اسم الشركة أو الاسم الكامل</label>
                            <input type="text" name="name" required placeholder="مثال: شركة النيل القابضة">
                        </div>
                        <div class="form-group">
                            <label>البريد الإلكتروني (يُحفظ للدخول واسترجاع الحساب)</label>
                            <input type="email" name="email" required placeholder="security@company.com">
                        </div>
                        <button type="submit" class="btn">إتمام الاشتراك السنوي وتوليد كلمة المرور</button>
                    </form>
                    <div class="links-row">
                        <a href="/login">لديك حساب؟ سجل الدخول</a>
                        <a href="/">الرئيسية</a>
                    </div>
                </div>
                """
                return html_response(base_layout("الاشتراك السنوي العالمي", content, lang=cur_lang))

            if path == "/register" and method == "POST":
                form = await parse_form(request)
                clean_email = form.get("email", "").strip().lower()
                clean_name = form.get("name", "").strip()
                plan_key = form.get("plan_key", "individual")
                clean_plan = plan_key if plan_key in PLANS else "individual"
                clean_type = "individual" if clean_plan == "individual" else "company"

                db = getattr(self.env, "DB", None)
                if db is None:
                    return redirect_response("/register?error=" + quote("قاعدة البيانات السحابية D1 غير مربوطة بعد"))

                await ensure_db(db)
                existing = to_py_obj(await db.prepare("SELECT id FROM accounts WHERE email = ?").bind(clean_email).first())
                if existing:
                    return redirect_response("/register?error=" + quote("هذا البريد الإلكتروني مسجل بالفعل"))

                generated_pass = generate_strong_password(10)
                pw_hash = hash_password(generated_pass)
                now_ts = int(time.time())
                expires_ts = now_ts + (365 * 86400)

                await db.prepare(
                    """
                    INSERT INTO accounts (account_type, plan_key, country, payment_method, payment_ref, payment_status, expires_at, name, email, password_hash, created_at)
                    VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)
                    """
                ).bind(
                    clean_type,
                    clean_plan,
                    form.get("country", "Global").strip(),
                    form.get("payment_method", "card").strip(),
                    form.get("payment_ref", "").strip(),
                    expires_ts,
                    clean_name,
                    clean_email,
                    pw_hash,
                    now_ts,
                ).run()

                token = create_session_token(clean_email, clean_type, clean_name, secret)
                cookie = f"hk_session={token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=86400"
                return redirect_response(f"/dashboard?new_pass={quote(generated_pass)}", cookie=cookie)

            if path == "/login" and method == "GET":
                if verify_session_token(get_cookie(request, "hk_session"), secret):
                    return redirect_response("/dashboard")
                error = query.get("error", "")
                msg = query.get("msg", "")
                err_html = f'<div class="alert-error">{html.escape(error)}</div>' if error else ""
                msg_html = f'<div class="alert-success">{html.escape(msg)}</div>' if msg else ""
                content = f"""
                <div class="card auth-card">
                    {lang_switcher_html(cur_lang, "/login")}
                    <div class="center">
                        <div class="badge">🔐 بوابة الدخول الآمن</div>
                        <h2>Horus Kemet</h2>
                        <p class="subtitle">تسجيل دخول الشركات والأفراد والمدير العام</p>
                    </div>
                    {err_html}
                    {msg_html}
                    <form method="post" action="/login">
                        <div class="form-group">
                            <label>البريد الإلكتروني (أو اسم المدير العام)</label>
                            <input type="text" name="identifier" required autocomplete="username">
                        </div>
                        <div class="form-group">
                            <label>كلمة المرور</label>
                            <input type="password" name="password" required autocomplete="current-password">
                        </div>
                        <button type="submit" class="btn">دخول آمن</button>
                    </form>
                    <div class="links-row">
                        <a href="/forgot-password">نسيت كلمة المرور؟ استرجاع بالإيميل</a>
                        <a href="/register">اشتراك سنوي جديد</a>
                    </div>
                </div>
                """
                return html_response(base_layout("تسجيل الدخول", content, lang=cur_lang))

            if path == "/login" and method == "POST":
                form = await parse_form(request)
                clean_id = form.get("identifier", "").strip().lower()
                password = form.get("password", "")
                admin_user = get_env_var(self.env, "ADMIN_USER", "admin").lower()
                admin_pass = get_env_var(self.env, "ADMIN_PASS", "Horus@2026")

                role = None
                display_name = ""
                if hmac.compare_digest(clean_id, admin_user) and hmac.compare_digest(password, admin_pass):
                    role = "super_admin"
                    display_name = "المدير العام"
                else:
                    db = getattr(self.env, "DB", None)
                    if db is not None:
                        await ensure_db(db)
                        row = to_py_obj(await db.prepare("SELECT account_type, name, password_hash FROM accounts WHERE email = ?").bind(clean_id).first())
                        if row and verify_password(password, row["password_hash"]):
                            role = row["account_type"]
                            display_name = row["name"]

                if not role:
                    return redirect_response("/login?error=" + quote("بيانات الدخول غير صحيحة"))

                token = create_session_token(clean_id, role, display_name, secret)
                cookie = f"hk_session={token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=86400"
                return redirect_response("/dashboard", cookie=cookie)

            if path == "/forgot-password" and method == "GET":
                error = query.get("error", "")
                msg = query.get("msg", "")
                err_html = f'<div class="alert-error">{html.escape(error)}</div>' if error else ""
                msg_html = f'<div class="alert-success">{html.escape(msg)}</div>' if msg else ""
                content = f"""
                <div class="card auth-card">
                    <div class="center">
                        <div class="badge">📧 استرجاع الحساب</div>
                        <h2>نسيت كلمة المرور؟</h2>
                        <p class="subtitle">أدخل البريد الإلكتروني المسجل وسنرسل لك رسالة لاستعادة حسابك فورًا</p>
                    </div>
                    {err_html}
                    {msg_html}
                    <form method="post" action="/forgot-password">
                        <div class="form-group">
                            <label>البريد الإلكتروني المسجل</label>
                            <input type="email" name="email" required placeholder="security@company.com">
                        </div>
                        <button type="submit" class="btn">إرسال رابط الاسترجاع على الإيميل</button>
                    </form>
                    <div class="links-row">
                        <a href="/login">العودة لتسجيل الدخول</a>
                        <a href="/">الرئيسية</a>
                    </div>
                </div>
                """
                return html_response(base_layout("استرجاع الحساب", content))

            if path == "/forgot-password" and method == "POST":
                form = await parse_form(request)
                clean_email = form.get("email", "").strip().lower()
                db = getattr(self.env, "DB", None)
                if db is None:
                    return redirect_response("/forgot-password?error=" + quote("قاعدة البيانات غير مربوطة بعد"))

                await ensure_db(db)
                row = to_py_obj(await db.prepare("SELECT id, name FROM accounts WHERE email = ?").bind(clean_email).first())
                if row:
                    reset_token = secrets.token_urlsafe(32)
                    expires = int(time.time()) + 3600
                    await db.prepare("UPDATE accounts SET reset_token = ?, reset_expires = ? WHERE id = ?").bind(reset_token, expires, row["id"]).run()
                    base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"
                    reset_link = f"{base_url}/reset-password?token={reset_token}"
                    await send_recovery_email(self.env, clean_email, row["name"], reset_link)

                return redirect_response(
                    "/forgot-password?msg=" + quote("إذا كان البريد مسجلاً لدينا فقد تم إرسال رسالة استرجاع الحساب إليه الآن")
                )

            if path == "/reset-password" and method == "GET":
                token = query.get("token", "")
                if not token:
                    return redirect_response("/login")
                error = query.get("error", "")
                err_html = f'<div class="alert-error">{html.escape(error)}</div>' if error else ""
                content = f"""
                <div class="card auth-card">
                    <div class="center">
                        <div class="badge">🔑 تعيين كلمة مرور جديدة</div>
                        <h2>استعادة حساب Horus Kemet</h2>
                        <p class="subtitle">أدخل كلمة المرور الجديدة أو اترك الحقل فارغًا ليولّد النظام كلمة قوية لك</p>
                    </div>
                    {err_html}
                    <form method="post" action="/reset-password">
                        <input type="hidden" name="token" value="{html.escape(token)}">
                        <div class="form-group">
                            <label>كلمة المرور الجديدة (اختياري — اتركها فارغة للتوليد التلقائي)</label>
                            <input type="text" name="new_password" placeholder="اتركه فارغًا لتوليد باسورد تلقائي قوي">
                        </div>
                        <button type="submit" class="btn">حفظ والدخول للحساب</button>
                    </form>
                </div>
                """
                return html_response(base_layout("تعيين كلمة مرور جديدة", content))

            if path == "/reset-password" and method == "POST":
                form = await parse_form(request)
                token_val = form.get("token", "").strip()
                new_pw = form.get("new_password", "").strip()
                db = getattr(self.env, "DB", None)
                if db is None:
                    return redirect_response("/login?error=" + quote("خطأ في قاعدة البيانات"))

                await ensure_db(db)
                row = to_py_obj(await db.prepare(
                    "SELECT id, account_type, name, email FROM accounts WHERE reset_token = ? AND reset_expires > ?"
                ).bind(token_val, int(time.time())).first())

                if not row:
                    return redirect_response("/forgot-password?error=" + quote("رابط الاسترجاع غير صالح أو انتهت صلاحيته"))

                final_pass = new_pw if new_pw else generate_strong_password(10)
                pw_hash = hash_password(final_pass)
                await db.prepare("UPDATE accounts SET password_hash = ?, reset_token = NULL, reset_expires = 0 WHERE id = ?").bind(pw_hash, row["id"]).run()

                session_token = create_session_token(row["email"], row["account_type"], row["name"], secret)
                cookie = f"hk_session={session_token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=86400"
                return redirect_response(f"/dashboard?new_pass={quote(final_pass)}", cookie=cookie)

            if path == "/logout":
                return redirect_response("/login", cookie="hk_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0")

            if path in ("/dashboard", "/dashboard/scan"):
                user = verify_session_token(get_cookie(request, "hk_session"), secret)
                if not user:
                    return redirect_response("/login")

                scan_result = ""
                scan_error = ""
                if path == "/dashboard/scan" and method == "POST":
                    form = await parse_form(request)
                    target_url = form.get("target_url", "").strip()
                    try:
                        score, summary, details_html = await run_security_audit(target_url)
                        db = getattr(self.env, "DB", None)
                        if db is not None:
                            await ensure_db(db)
                            await db.prepare(
                                "INSERT INTO security_scans (owner_email, target_url, score, summary, scanned_at) VALUES (?, ?, ?, ?, ?)"
                            ).bind(user["identifier"], target_url, score, summary, int(time.time())).run()
                        scan_result = f"""
                        <div class="alert-success">
                            <strong>تقرير الفحص الفوري للرابط: {html.escape(target_url)}</strong><br>
                            <strong>{html.escape(summary)}</strong><hr style="border-color: rgba(16,185,129,0.2); margin: 10px 0;">
                            {details_html}
                        </div>
                        """
                    except Exception as exc:
                        scan_error = html.escape(f"تعذر فحص الرابط: {exc}")

                new_pass = query.get("new_pass", "")
                role_map = {
                    "super_admin": "المدير العام للمنظومة",
                    "company": "حساب شركة معتمدة (اشتراك سنوي)",
                    "individual": "حساب فردي (اشتراك سنوي)",
                }
                role_label = role_map.get(user["role"], "مستخدم")
                pass_banner = (
                    f"""
                    <div class="alert-success center">
                        🎉 تم تفعيل اشتراكك السنوي بنجاح! يرجى حفظ كلمة المرور الخاصة بك للدخول مستقبلاً:<br>
                        <span class="pass-box">{html.escape(new_pass)}</span>
                    </div>
                    """
                    if new_pass
                    else ""
                )
                err_banner = f'<div class="alert-error">{scan_error}</div>' if scan_error else ""
                scans_rows_html = '<tr><td colspan="3" style="color:#94a3b8;">لا توجد عمليات فحص مسجلة بعد.</td></tr>'
                admin_section_html = ""

                db = getattr(self.env, "DB", None)
                if db is not None:
                    await ensure_db(db)
                    if user["role"] == "super_admin":
                        scans_res = to_py_obj(await db.prepare(
                            "SELECT owner_email, target_url, score, summary FROM security_scans ORDER BY id DESC LIMIT 15"
                        ).all()) or {}
                        acc_res = to_py_obj(await db.prepare(
                            "SELECT plan_key, country, payment_method, payment_ref, name, email FROM accounts ORDER BY id DESC LIMIT 20"
                        ).all()) or {}
                        acc_rows = acc_res.get("results", []) if isinstance(acc_res, dict) else []
                        if acc_rows:
                            acc_trs = "".join(
                                f"<tr><td>{html.escape(str(r.get('name','')))}</td><td>{html.escape(str(r.get('email','')))}</td><td>{html.escape(str(r.get('country','')))}</td><td>{html.escape(str(r.get('plan_key','')))}</td><td>{html.escape(str(r.get('payment_ref') or r.get('payment_method','')))}</td></tr>"
                                for r in acc_rows
                            )
                        else:
                            acc_trs = '<tr><td colspan="5" style="color:#94a3b8;">لا توجد حسابات مسجلة بعد.</td></tr>'

                        admin_section_html = f"""
                        <div class="panel">
                            <h3>🏢 الشركات والأفراد المشتركون عالميًا في Horus Kemet</h3>
                            <table>
                                <thead><tr><th>الاسم</th><th>البريد الإلكتروني</th><th>الدولة</th><th>الباقة</th><th>مرجع الدفع</th></tr></thead>
                                <tbody>{acc_trs}</tbody>
                            </table>
                        </div>
                        """
                    else:
                        scans_res = to_py_obj(await db.prepare(
                            "SELECT target_url, score, summary FROM security_scans WHERE owner_email = ? ORDER BY id DESC LIMIT 10"
                        ).bind(user["identifier"]).all()) or {}

                    scan_rows = scans_res.get("results", []) if isinstance(scans_res, dict) else []
                    if scan_rows:
                        scans_rows_html = "".join(
                            f"<tr><td>{html.escape(str(r.get('target_url','')))}</td><td><span class='score-pill'>{r.get('score',0)}%</span></td><td>{html.escape(str(r.get('summary','')))}</td></tr>"
                            for r in scan_rows
                        )

                content = f"""
                <div class="card">
                    <div class="top-bar">
                        <div>
                            <div class="badge">🛡️ مركز قيادة Horus Kemet العالمي</div>
                            <h2>مرحبًا، {html.escape(user['name'])}</h2>
                            <p style="color:#94a3b8; font-size:0.9rem;">{role_label} | {html.escape(user['identifier'])}</p>
                        </div>
                        <a href="/logout" class="btn btn-outline btn-sm">تسجيل الخروج</a>
                    </div>

                    {pass_banner}
                    {err_banner}
                    {scan_result}

                    <div class="panel">
                        <h3>🔍 فاحص أمان المواقع ورؤوس الحماية (HTTPS Security Audit)</h3>
                        <p class="subtitle" style="margin-bottom:14px;">أدخل رابط موقع الشركة أو التطبيق لفحص شهادة SSL ورؤوس الأمان السحابية فورًا:</p>
                        <form method="post" action="/dashboard/scan" class="inline-form">
                            <input type="text" name="target_url" required placeholder="https://example.com">
                            <button type="submit" class="btn">بدء الفحص الأمني</button>
                        </form>
                    </div>

                    <div class="panel">
                        <h3>📋 سجل المراقبة والتقارير الأمنية</h3>
                        <table>
                            <thead><tr><th>النطاق / الرابط</th><th>درجة الأمان</th><th>ملخص الفحص</th></tr></thead>
                            <tbody>{scans_rows_html}</tbody>
                        </table>
                    </div>

                    {admin_section_html}
                    <div class="status-bar">● جميع وحدات الحماية تعمل بلغة Python 100% ومتوافقة تمامًا مع Cloudflare</div>
                </div>
                """
                return html_response(base_layout("مركز القيادة", content, wide=True))

            return redirect_response("/")
        except Exception as fatal_err:
            return html_response(f"<h3>Internal Error</h3><pre>{html.escape(str(fatal_err))}</pre>", status=500)
