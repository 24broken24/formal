import os
import uuid
import datetime as dt
import psycopg2
import requests
from flask import Flask, request, redirect, make_response, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

APP_NAME = os.getenv("APP_NAME")
LOGIN_TITLE = os.getenv("LOGIN_TITLE")
REGISTER_TITLE = os.getenv("REGISTER_TITLE")
WELCOME_MESSAGE = os.getenv("WELCOME_MESSAGE")

DB_HOST = os.getenv("DB_HOST", "postgres")
DB_PORT = int(os.getenv("DB_PORT", "5432"))
DB_NAME = os.getenv("DB_NAME", "usersdb")
DB_USER = os.getenv("DB_USER", "user")
DB_PASSWORD = os.getenv("DB_PASSWORD", "password")

NOTIFICATION_URL = os.getenv("NOTIFICATION_URL", "http://notification-service:8000")
PROFILE_PUBLIC_URL = os.getenv("PROFILE_PUBLIC_URL", "/")

SESSION_COOKIE = "session_token"

def db_conn():
    return psycopg2.connect(
        host=DB_HOST, port=DB_PORT, dbname=DB_NAME, user=DB_USER, password=DB_PASSWORD
    )

def init_db():
    try:
        with db_conn() as conn, conn.cursor() as cur:
            cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TIMESTAMP NOT NULL DEFAULT NOW()
            );
            """)
            cur.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                expires_at TIMESTAMP NOT NULL
            );
            """)
            conn.commit()
    except Exception as e:
        print(f"Database initialization warning: {e}")

def is_db_ready() -> bool:
    try:
        with db_conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1;")
            cur.fetchone()
        return True
    except Exception:
        return False

def create_session(username: str) -> str:
    token = str(uuid.uuid4())
    expires = dt.datetime.utcnow() + dt.timedelta(days=1)
    with db_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO sessions(token, username, expires_at) VALUES (%s, %s, %s)",
            (token, username, expires),
        )
        conn.commit()
    return token

def validate_session_token(token: str):
    if not token:
        return None
    with db_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT username, expires_at FROM sessions WHERE token=%s", (token,))
        row = cur.fetchone()
    if not row:
        return None
    username, expires_at = row
    if expires_at < dt.datetime.utcnow():
        return None
    return username

app = Flask(__name__)

HOME_HTML = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>{{app_name}}</title>
<style>
body {
  background-color: #e8e8e8;
  font-family: Verdana, Arial;
  padding: 50px;
}
.main {
  background-color: white;
  width: 500px;
  margin: 0 auto;
  padding: 30px;
  border: 2px solid #4CAF50;
}
h1 {
  color: #4CAF50;
  font-size: 28px;
  margin-bottom: 15px;
}
.text {
  color: #555;
  margin-bottom: 25px;
  font-size: 16px;
}
.menu {
  list-style: none;
  padding: 0;
}
.menu li {
  margin: 8px 0;
}
.menu a {
  display: block;
  background-color: #4CAF50;
  color: white;
  padding: 12px;
  text-decoration: none;
  font-size: 16px;
}
.menu a:hover {
  background-color: #45a049;
}
</style>
</head>
<body>
  <div class="main">
    <h1>{{app_name}}</h1>
    <p class="text">{{welcome}}</p>
    <ul class="menu">
      <li><a href="/login">Войти</a></li>
      <li><a href="/register">Зарегистрироваться</a></li>
      <li><a href="{{profile_url}}/profile">Личный кабинет</a></li>
    </ul>
  </div>
</body>
</html>
"""

LOGIN_HTML = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>{{title}}</title>
<style>
body {
  background-color: #e8e8e8;
  font-family: Verdana, Arial;
  padding: 50px;
}
.form-box {
  background-color: white;
  width: 400px;
  margin: 0 auto;
  padding: 25px;
  border: 2px solid #4CAF50;
}
h1 {
  color: #4CAF50;
  font-size: 24px;
  margin-bottom: 20px;
}
.error-msg {
  background-color: #ffcccc;
  color: #cc0000;
  padding: 10px;
  margin-bottom: 15px;
  border: 1px solid #cc0000;
}
.field {
  margin-bottom: 15px;
}
.field label {
  display: block;
  margin-bottom: 5px;
  color: #333;
  font-weight: bold;
}
.field input {
  width: 100%;
  padding: 8px;
  border: 1px solid #ccc;
  font-size: 14px;
}
.submit-btn {
  width: 100%;
  padding: 10px;
  background-color: #4CAF50;
  color: white;
  border: none;
  font-size: 16px;
  cursor: pointer;
  margin-top: 10px;
}
.submit-btn:hover {
  background-color: #45a049;
}
.back {
  text-align: center;
  margin-top: 15px;
}
.back a {
  color: #4CAF50;
  text-decoration: none;
}
</style>
</head>
<body>
  <div class="form-box">
    <h1>{{title}}</h1>
    {% if error %}<div class="error-msg">{{error}}</div>{% endif %}
    <form method="post">
      <div class="field">
        <label>Логин:</label>
        <input name="username" type="text" required>
      </div>
      <div class="field">
        <label>Пароль:</label>
        <input name="password" type="password" required>
      </div>
      <button type="submit" class="submit-btn">Войти</button>
    </form>
    <div class="back">
      <a href="/">Назад на главную</a>
    </div>
  </div>
</body>
</html>
"""

REGISTER_HTML = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>{{title}}</title>
<style>
body {
  background-color: #e8e8e8;
  font-family: Verdana, Arial;
  padding: 50px;
}
.form-box {
  background-color: white;
  width: 400px;
  margin: 0 auto;
  padding: 25px;
  border: 2px solid #4CAF50;
}
h1 {
  color: #4CAF50;
  font-size: 24px;
  margin-bottom: 20px;
}
.error-msg {
  background-color: #ffcccc;
  color: #cc0000;
  padding: 10px;
  margin-bottom: 15px;
  border: 1px solid #cc0000;
}
.field {
  margin-bottom: 15px;
}
.field label {
  display: block;
  margin-bottom: 5px;
  color: #333;
  font-weight: bold;
}
.field input, .field select {
  width: 100%;
  padding: 8px;
  border: 1px solid #ccc;
  font-size: 14px;
}
.submit-btn {
  width: 100%;
  padding: 10px;
  background-color: #4CAF50;
  color: white;
  border: none;
  font-size: 16px;
  cursor: pointer;
  margin-top: 10px;
}
.submit-btn:hover {
  background-color: #45a049;
}
.back {
  text-align: center;
  margin-top: 15px;
}
.back a {
  color: #4CAF50;
  text-decoration: none;
}
</style>
</head>
<body>
  <div class="form-box">
    <h1>{{title}}</h1>
    {% if error %}<div class="error-msg">{{error}}</div>{% endif %}
    <form method="post">
      <div class="field">
        <label>Логин:</label>
        <input name="username" type="text" required>
      </div>
      <div class="field">
        <label>Пароль:</label>
        <input name="password" type="password" required>
      </div>
      <div class="field">
        <label>Статус:</label>
        <select name="status">
          <option value="active">active</option>
          <option value="inactive">inactive</option>
          <option value="blocked">blocked</option>
        </select>
      </div>
      <button type="submit" class="submit-btn">Создать аккаунт</button>
    </form>
    <div class="back">
      <a href="/">Назад на главную</a>
    </div>
  </div>
</body>
</html>
"""

@app.before_request
def _startup_once():
    if not getattr(app, "_db_inited", False):
        init_db()
        app._db_inited = True

@app.get("/")
def home():
    return render_template_string(
        HOME_HTML,
        app_name=APP_NAME,
        welcome=WELCOME_MESSAGE,
        profile_url=PROFILE_PUBLIC_URL.rstrip("/"),
    )

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template_string(LOGIN_HTML, title=LOGIN_TITLE, error=None)

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    with db_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT password_hash, status FROM users WHERE username=%s", (username,))
        row = cur.fetchone()

    if not row:
        return render_template_string(LOGIN_HTML, title=LOGIN_TITLE, error="Пользователь не найден")

    password_hash, status = row
    if status == "blocked":
        return render_template_string(LOGIN_HTML, title=LOGIN_TITLE, error="Пользователь заблокирован")
    if not check_password_hash(password_hash, password):
        return render_template_string(LOGIN_HTML, title=LOGIN_TITLE, error="Неверный пароль")

    token = create_session(username)
    resp = make_response(redirect(PROFILE_PUBLIC_URL.rstrip("/") + "/profile"))
    resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="Lax")
    return resp

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template_string(REGISTER_HTML, title=REGISTER_TITLE, error=None)

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    status = (request.form.get("status") or "active").strip()

    if not username or not password:
        return render_template_string(REGISTER_HTML, title=REGISTER_TITLE, error="Заполните поля")

    password_hash = generate_password_hash(password)

    try:
        with db_conn() as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO users(username, password_hash, status) VALUES (%s, %s, %s)",
                (username, password_hash, status),
            )
            conn.commit()
    except Exception:
        return render_template_string(REGISTER_HTML, title=REGISTER_TITLE, error="Такой логин уже существует")

    try:
        requests.post(
            NOTIFICATION_URL.rstrip("/") + "/api/notify/register",
            json={"username": username},
            timeout=2,
        )
    except Exception:
        pass

    return redirect("/login")

@app.get("/logout")
def logout():
    resp = make_response(redirect("/"))
    resp.delete_cookie(SESSION_COOKIE)
    return resp

@app.get("/api/validate")
def api_validate():
    token = request.args.get("token") or request.cookies.get(SESSION_COOKIE)
    username = validate_session_token(token)
    if not username:
        return {"valid": False}, 401
    return {"valid": True, "username": username}, 200

@app.get("/health/live")
def health_live():
    try:
        is_db_ready()
        return {"status": "alive"}, 200
    except Exception:
        return {"status": "alive"}, 200  

@app.get("/health/ready")
def health_ready():
    return ({"status": "ready"}, 200) if is_db_ready() else ({"status": "not_ready"}, 503)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)

