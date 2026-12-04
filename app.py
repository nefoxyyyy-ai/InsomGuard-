"""
Сайт InsomGuard: главная, вход/регистрация, личный кабинет со списком серверов.

Запуск:  pip install -r requirements.txt  &&  python3 app.py
Настройки берутся из переменных окружения или из файла .env (см. .env.example).
"""
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import timedelta
from functools import wraps
from urllib.parse import urlencode

import requests
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE, "data")
os.makedirs(DATA_DIR, exist_ok=True)


def load_env(path):
    """Мини-парсер .env, чтобы не требовать лишних библиотек."""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_env(os.path.join(BASE, ".env"))

CLIENT_ID = os.getenv("DISCORD_CLIENT_ID", "").strip()
CLIENT_SECRET = os.getenv("DISCORD_CLIENT_SECRET", "").strip()
BOT_TOKEN = os.getenv("DISCORD_TOKEN", "").strip()
BASE_URL = os.getenv("BASE_URL", "").strip().rstrip("/")
BOT_PERMISSIONS = os.getenv("BOT_PERMISSIONS", "8").strip()
API = "https://discord.com/api/v10"
DB_PATH = os.path.join(DATA_DIR, "site.db")


def load_secret_key():
    env = os.getenv("SECRET_KEY")
    if env:
        return env
    path = os.path.join(DATA_DIR, "secret.key")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open(path, "w", encoding="utf-8") as f:
        f.write(key)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    MAX_CONTENT_LENGTH=64 * 1024,
)
if os.getenv("TRUST_PROXY", "0") == "1":
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# ------------------------------------------------------------------ база данных
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    login TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    pw_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    discord_id TEXT UNIQUE,
    discord_name TEXT,
    discord_avatar TEXT,
    guilds_json TEXT,
    guilds_updated INTEGER
);
"""


def init_db():
    con = sqlite3.connect(DB_PATH)
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    con.commit()
    con.close()


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    con = g.pop("db", None)
    if con is not None:
        con.close()


init_db()

# ------------------------------------------------------------------ безопасность
LOGIN_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
DUMMY_HASH = generate_password_hash("insomguard-dummy-password")

_attempts = {}
_attempts_lock = threading.Lock()


def too_many(key, limit, window):
    now = time.time()
    with _attempts_lock:
        recent = [t for t in _attempts.get(key, []) if now - t < window]
        _attempts[key] = recent
        return len(recent) >= limit


def note_attempt(key):
    with _attempts_lock:
        _attempts.setdefault(key, []).append(time.time())


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        expected = session.get("csrf", "")
        if not sent or not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
            abort(400)


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' https://cdn.discordapp.com data:; "
        "style-src 'self'; script-src 'self'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'self'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    if request.path.startswith(("/dashboard", "/login", "/register", "/discord")):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ------------------------------------------------------------------ пользователь
def current_user():
    if "user" in g:
        return g.user
    uid = session.get("uid")
    g.user = db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone() if uid else None
    if uid and g.user is None:
        session.clear()
    return g.user


@app.context_processor
def inject_user():
    return {"user": current_user()}


def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if current_user() is None:
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapper


def start_session(user_id):
    session.clear()           # защита от фиксации сессии
    session["uid"] = user_id
    session["csrf"] = secrets.token_urlsafe(32)
    session.permanent = True


# ------------------------------------------------------------------ Discord
_bot_cache = {"at": 0.0, "ids": None}
_bot_lock = threading.Lock()


def bot_guild_ids():
    """ID серверов, где сидит бот. None, если узнать не удалось (кэш на 60 секунд)."""
    if not BOT_TOKEN:
        return None
    now = time.time()
    with _bot_lock:
        if now - _bot_cache["at"] < 60:
            return _bot_cache["ids"]
    ids, after = set(), None
    try:
        for _ in range(50):
            params = {"limit": 200}
            if after:
                params["after"] = after
            r = requests.get(f"{API}/users/@me/guilds", params=params, timeout=8,
                             headers={"Authorization": f"Bot {BOT_TOKEN}"})
            if r.status_code != 200:
                raise RuntimeError(r.status_code)
            page = r.json()
            ids.update(x["id"] for x in page)
            if len(page) < 200:
                break
            after = page[-1]["id"]
        result = ids
    except Exception:
        result = None
    with _bot_lock:
        _bot_cache.update(at=now, ids=result)
    return result


def redirect_uri():
    return f"{BASE_URL}/discord/callback" if BASE_URL else url_for("discord_callback", _external=True)


def invite_url(guild_id):
    if not CLIENT_ID:
        return None
    return "https://discord.com/oauth2/authorize?" + urlencode({
        "client_id": CLIENT_ID,
        "scope": "bot applications.commands",
        "permissions": BOT_PERMISSIONS,
        "guild_id": guild_id,
        "disable_guild_select": "true",
    })


def normalize_guilds(raw):
    out = []
    for gd in raw:
        perms = int(gd.get("permissions") or 0)
        owner = bool(gd.get("owner"))
        out.append({
            "id": gd["id"],
            "name": gd["name"],
            "icon": gd.get("icon"),
            "owner": owner,
            # ADMINISTRATOR (0x8) или MANAGE_GUILD (0x20): без них Discord не даст добавить бота
            "can_manage": owner or bool(perms & 0x8) or bool(perms & 0x20),
        })
    out.sort(key=lambda x: (not x["can_manage"], x["name"].lower()))
    return out


def ago(ts):
    d = max(0, int(time.time()) - int(ts or 0))
    if d < 60:
        return "только что"
    if d < 3600:
        return f"{d // 60} мин. назад"
    if d < 86400:
        return f"{d // 3600} ч. назад"
    return f"{d // 86400} дн. назад"


@app.template_filter("initials")
def initials(name):
    words = [w for w in re.split(r"\s+", (name or "").strip()) if w]
    return "".join(w[0] for w in words[:3]).upper() or "?"


# ------------------------------------------------------------------ страницы
@app.get("/")
def index():
    ids = bot_guild_ids()
    return render_template("index.html", servers_count=len(ids) if ids is not None else None)


def render_auth(tab, errors=None, values=None, status=200):
    return render_template("auth.html", tab=tab, errors=errors or [], values=values or {}), status


@app.get("/login")
def login():
    if current_user():
        return redirect(url_for("dashboard"))
    return render_auth("login")


@app.post("/login")
def login_post():
    ident = request.form.get("ident", "").strip()[:255]
    password = request.form.get("password", "")[:128]
    key = f"login:{request.remote_addr}"
    if too_many(key, 6, 300):
        return render_auth("login", ["Слишком много попыток входа. Подождите пять минут и попробуйте снова."],
                           {"ident": ident}, 429)
    row = db().execute("SELECT * FROM users WHERE login = ? OR email = ?", (ident, ident)).fetchone()
    # проверяем хеш и для несуществующего пользователя, чтобы время ответа не выдавало, есть ли такой логин
    ok = check_password_hash(row["pw_hash"] if row else DUMMY_HASH, password)
    if not row or not ok:
        note_attempt(key)
        return render_auth("login", ["Неверный логин, почта или пароль."], {"ident": ident}, 401)
    start_session(row["id"])
    return redirect(url_for("dashboard"))


@app.get("/register")
def register():
    if current_user():
        return redirect(url_for("dashboard"))
    return render_auth("register")


@app.post("/register")
def register_post():
    login_ = request.form.get("login", "").strip()
    email = request.form.get("email", "").strip().lower()
    pw = request.form.get("password", "")
    pw2 = request.form.get("password2", "")
    values = {"login": login_, "email": email}

    errors = []
    if not LOGIN_RE.match(login_):
        errors.append("Логин: от 3 до 32 символов, только латиница, цифры и знаки _ . -")
    if len(email) > 320 or not EMAIL_RE.match(email):
        errors.append("Введите настоящую почту, например name@example.com.")
    if not 8 <= len(pw) <= 128:
        errors.append("Пароль: от 8 до 128 символов.")
    elif pw != pw2:
        errors.append("Пароли не совпадают.")
    key = f"register:{request.remote_addr}"
    if too_many(key, 10, 3600):
        errors.append("Слишком много регистраций с вашего адреса. Попробуйте позже.")
    if errors:
        return render_auth("register", errors, values, 400)

    note_attempt(key)
    try:
        cur = db().execute(
            "INSERT INTO users (login, email, pw_hash, created_at) VALUES (?, ?, ?, ?)",
            (login_, email, generate_password_hash(pw), int(time.time())))
        db().commit()
    except sqlite3.IntegrityError:
        return render_auth("register", ["Этот логин или почта уже заняты."], values, 409)

    start_session(cur.lastrowid)           # сразу в личный кабинет, без страницы входа
    return redirect(url_for("dashboard"))


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.get("/dashboard")
@login_required
def dashboard():
    u = current_user()
    guilds = json.loads(u["guilds_json"]) if u["guilds_json"] else None
    bot_ids = bot_guild_ids() if guilds else None
    if guilds:
        for gd in guilds:
            gd["has_bot"] = (gd["id"] in bot_ids) if bot_ids is not None else None
            gd["invite"] = invite_url(gd["id"])
            gd["icon_url"] = (f"https://cdn.discordapp.com/icons/{gd['id']}/{gd['icon']}.png?size=128"
                              if gd["icon"] else None)
    counts = None
    if guilds:
        counts = {
            "all": len(guilds),
            "bot": sum(1 for x in guilds if x["has_bot"]),
            "nobot": sum(1 for x in guilds if not x["has_bot"]),
        }
    avatar = (f"https://cdn.discordapp.com/avatars/{u['discord_id']}/{u['discord_avatar']}.png?size=64"
              if u["discord_id"] and u["discord_avatar"] else None)
    return render_template(
        "dashboard.html", guilds=guilds, counts=counts, avatar=avatar,
        bot_status_known=bot_ids is not None,
        oauth_ready=bool(CLIENT_ID and CLIENT_SECRET),
        updated=ago(u["guilds_updated"]) if u["guilds_updated"] else None)


# ------------------------------------------------------------------ привязка Discord
@app.get("/discord/login")
@login_required
def discord_login():
    if not (CLIENT_ID and CLIENT_SECRET):
        flash("Вход через Discord не настроен: администратор сайта не указал ключи приложения.", "error")
        return redirect(url_for("dashboard"))
    silent = request.args.get("silent") == "1"
    session["oauth_state"] = secrets.token_urlsafe(24)
    session["oauth_silent"] = silent
    params = {
        "client_id": CLIENT_ID,
        "response_type": "code",
        "redirect_uri": redirect_uri(),
        "scope": "identify guilds",
        "state": session["oauth_state"],
    }
    if silent:
        params["prompt"] = "none"         # без лишнего окна, если доступ уже выдавали
    return redirect("https://discord.com/oauth2/authorize?" + urlencode(params))


@app.get("/discord/callback")
@login_required
def discord_callback():
    expected = session.pop("oauth_state", None)
    silent = session.pop("oauth_silent", False)
    state = request.args.get("state", "")
    if not expected or not hmac.compare_digest(state.encode(), expected.encode()):
        flash("Не удалось подтвердить запрос. Нажмите «Подключить Discord» ещё раз.", "error")
        return redirect(url_for("dashboard"))
    if request.args.get("error"):
        if silent:
            return redirect(url_for("discord_login"))
        flash("Вы отменили подключение Discord.", "error")
        return redirect(url_for("dashboard"))
    code = request.args.get("code")
    if not code:
        return redirect(url_for("dashboard"))

    token = None
    try:
        tr = requests.post(f"{API}/oauth2/token", timeout=10, auth=(CLIENT_ID, CLIENT_SECRET), data={
            "grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri()})
        tr.raise_for_status()
        token = tr.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        me = requests.get(f"{API}/users/@me", headers=headers, timeout=10)
        gl = requests.get(f"{API}/users/@me/guilds", headers=headers, timeout=10)
        me.raise_for_status()
        gl.raise_for_status()
        me, guilds = me.json(), normalize_guilds(gl.json())
    except (requests.RequestException, KeyError, ValueError):
        flash("Не получилось связаться с Discord. Попробуйте ещё раз через минуту.", "error")
        return redirect(url_for("dashboard"))
    finally:
        if token:                         # токен нам больше не нужен: список серверов уже сохранён
            try:
                requests.post(f"{API}/oauth2/token/revoke", timeout=5, auth=(CLIENT_ID, CLIENT_SECRET),
                              data={"token": token, "token_type_hint": "access_token"})
            except requests.RequestException:
                pass

    u = current_user()
    taken = db().execute("SELECT id FROM users WHERE discord_id = ? AND id != ?", (me["id"], u["id"])).fetchone()
    if taken:
        flash("Этот Discord-аккаунт уже привязан к другому аккаунту на сайте.", "error")
        return redirect(url_for("dashboard"))
    db().execute(
        "UPDATE users SET discord_id=?, discord_name=?, discord_avatar=?, guilds_json=?, guilds_updated=? WHERE id=?",
        (me["id"], me.get("global_name") or me["username"], me.get("avatar"),
         json.dumps(guilds, ensure_ascii=False), int(time.time()), u["id"]))
    db().commit()
    flash("Discord подключён, список серверов обновлён.", "ok")
    return redirect(url_for("dashboard"))


@app.post("/discord/unlink")
@login_required
def discord_unlink():
    db().execute(
        "UPDATE users SET discord_id=NULL, discord_name=NULL, discord_avatar=NULL, "
        "guilds_json=NULL, guilds_updated=NULL WHERE id=?", (current_user()["id"],))
    db().commit()
    flash("Discord отвязан от аккаунта.", "ok")
    return redirect(url_for("dashboard"))


# ------------------------------------------------------------------ ошибки
@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
def client_error(e):
    texts = {
        400: "Форма устарела. Обновите страницу и попробуйте снова.",
        404: "Такой страницы нет.",
        405: "Так открыть эту страницу нельзя.",
        413: "Слишком большой запрос.",
    }
    return render_template("error.html", code=e.code, text=texts.get(e.code, "Ошибка запроса.")), e.code


@app.errorhandler(500)
def server_error(_e):
    return render_template("error.html", code=500, text="Что-то сломалось на нашей стороне. Попробуйте позже."), 500


if __name__ == "__main__":
    port = int(os.getenv("SERVER_PORT") or os.getenv("PORT") or 8080)
    host = os.getenv("HOST", "0.0.0.0")
    try:
        from waitress import serve
        print(f"Сайт запущен на http://{host}:{port}")
        serve(app, host=host, port=port, threads=8)
    except ImportError:
        app.run(host=host, port=port)
