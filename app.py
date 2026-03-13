import csv
import io
import os
import sqlite3
from datetime import date
from io import BytesIO
import secrets
from datetime import datetime
from functools import wraps

from flask import Flask, g, redirect, render_template, request, session, url_for
from flask import Response
import qrcode
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SPORTS_SECRET_KEY", "change-me-in-production")

DB_PATH = os.path.join(os.path.dirname(__file__), "sports.db")

SPORTS = ["Cricket", "Football", "Basketball", "Badminton", "Tennis", "Volleyball"]
THEMES = ["classic", "club"]
MAX_PLAYERS = {
    "Cricket": 11,
    "Football": 11,
    "Basketball": 5,
    "Badminton": 1,
    "Tennis": 1,
    "Volleyball": 6,
}
PROFILE = {
    "name": "Dharshan C.S",
    "role": "Frontend Developer Intern | BCA Student",
    "location": "Bengaluru, Karnataka",
    "email": "csdharshan9@gmail.com",
    "phone": "8807936883",
    "github": "https://github.com/dharshan-cs",
    "linkedin": "https://www.linkedin.com/in/dharshan-cs-bb11a7381",
}
CLUB_HOURS = "Mon-Sat, 9:00-18:00"

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            webauthn_cred_id TEXT,
            webauthn_pubkey TEXT,
            webauthn_signcount INTEGER DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS players (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            sport TEXT NOT NULL,
            age INTEGER NOT NULL,
            phone TEXT,
            team_id INTEGER,
            matches_played INTEGER NOT NULL DEFAULT 0,
            goals INTEGER NOT NULL DEFAULT 0,
            assists INTEGER NOT NULL DEFAULT 0,
            joined TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS teams (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            sport TEXT NOT NULL,
            coach TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS matches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sport TEXT NOT NULL DEFAULT 'Cricket',
            team_a TEXT NOT NULL,
            team_b TEXT NOT NULL,
            match_date TEXT NOT NULL,
            venue TEXT,
            score_a INTEGER,
            score_b INTEGER,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            buyer TEXT NOT NULL,
            item TEXT NOT NULL,
            quantity INTEGER NOT NULL,
            unit REAL NOT NULL,
            total REAL NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS match_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            match_id INTEGER NOT NULL,
            minute INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            player TEXT,
            description TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT,
            rating INTEGER NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )
    db.commit()
    ensure_schema()
    ensure_default_admin()

def ensure_schema():
    db = get_db()
    cols = db.execute("PRAGMA table_info(users)").fetchall()
    col_names = {c["name"] for c in cols}
    if "role" not in col_names:
        db.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
        db.commit()
    if "webauthn_cred_id" not in col_names:
        db.execute("ALTER TABLE users ADD COLUMN webauthn_cred_id TEXT")
        db.commit()
    if "webauthn_pubkey" not in col_names:
        db.execute("ALTER TABLE users ADD COLUMN webauthn_pubkey TEXT")
        db.commit()
    if "webauthn_signcount" not in col_names:
        db.execute("ALTER TABLE users ADD COLUMN webauthn_signcount INTEGER DEFAULT 0")
        db.commit()
    match_cols = db.execute("PRAGMA table_info(matches)").fetchall()
    match_names = {c["name"] for c in match_cols}
    if "sport" not in match_names:
        db.execute("ALTER TABLE matches ADD COLUMN sport TEXT NOT NULL DEFAULT 'Cricket'")
        db.commit()
    player_cols = db.execute("PRAGMA table_info(players)").fetchall()
    player_names = {c["name"] for c in player_cols}
    if "team_id" not in player_names:
        db.execute("ALTER TABLE players ADD COLUMN team_id INTEGER")
        db.commit()
    if "matches_played" not in player_names:
        db.execute("ALTER TABLE players ADD COLUMN matches_played INTEGER NOT NULL DEFAULT 0")
        db.commit()
    if "goals" not in player_names:
        db.execute("ALTER TABLE players ADD COLUMN goals INTEGER NOT NULL DEFAULT 0")
        db.commit()
    if "assists" not in player_names:
        db.execute("ALTER TABLE players ADD COLUMN assists INTEGER NOT NULL DEFAULT 0")
        db.commit()

def log_action(action, details=""):
    db = get_db()
    actor = session.get("username", "system")
    db.execute(
        "INSERT INTO audit_logs (actor, action, details, created_at) VALUES (?, ?, ?, ?)",
        (actor, action, details, datetime.now().strftime("%Y-%m-%d %H:%M")),
    )
    db.commit()

def ensure_default_admin():
    db = get_db()
    admin = db.execute("SELECT id FROM users WHERE role = 'admin'").fetchone()
    if admin is None:
        db.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            ("admin", generate_password_hash("admin123"), "admin", datetime.now().strftime("%Y-%m-%d %H:%M")),
        )
        db.commit()

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped

def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            return redirect(url_for("dashboard"))
        if not session.get("panel_access"):
            return redirect(url_for("admin_access"))
        return view(*args, **kwargs)
    return wrapped

def current_user():
    if "user_id" not in session:
        return None
    db = get_db()
    user = db.execute("SELECT id, username, role FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    return user

@app.context_processor
def inject_theme():
    theme = session.get("theme", "classic")
    return {"theme": theme, "profile": PROFILE, "club_hours": CLUB_HOURS}

@app.route("/")
def index():
    db = get_db()
    stats = {
        "players": db.execute("SELECT COUNT(*) AS c FROM players").fetchone()["c"],
        "matches": db.execute("SELECT COUNT(*) AS c FROM matches").fetchone()["c"],
        "orders": db.execute("SELECT COUNT(*) AS c FROM orders").fetchone()["c"],
    }
    return render_template("index.html", user=current_user(), stats=stats)

@app.route("/qr")
def qr_code():
    qr_type = request.args.get("type", "register")
    if qr_type not in ("register", "feedback"):
        qr_type = "register"
    target = url_for("register", _external=True) if qr_type == "register" else url_for("feedback_page", _external=True)
    img = qrcode.make(target)
    buffer = BytesIO()
    img.save(buffer, format="PNG")
    buffer.seek(0)
    return Response(buffer.getvalue(), mimetype="image/png")

@app.route("/about")
def about():
    return render_template("about.html", user=current_user())

@app.route("/portfolio")
def portfolio():
    return render_template("portfolio.html", user=current_user())

@app.route("/demo")
def demo():
    db = get_db()
    stats = {
        "players": db.execute("SELECT COUNT(*) AS c FROM players").fetchone()["c"],
        "matches": db.execute("SELECT COUNT(*) AS c FROM matches").fetchone()["c"],
        "orders": db.execute("SELECT COUNT(*) AS c FROM orders").fetchone()["c"],
        "teams": db.execute("SELECT COUNT(*) AS c FROM teams").fetchone()["c"],
    }
    return render_template("demo.html", stats=stats, user=current_user())

@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    stats = {
        "players": db.execute("SELECT COUNT(*) AS c FROM players").fetchone()["c"],
        "matches": db.execute("SELECT COUNT(*) AS c FROM matches").fetchone()["c"],
        "orders": db.execute("SELECT COUNT(*) AS c FROM orders").fetchone()["c"],
        "users": db.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"],
    }
    max_count = max(stats.values()) if stats else 1
    if max_count == 0:
        max_count = 1
    chart = [
        {"label": "Players", "value": stats["players"], "percent": int(stats["players"] / max_count * 100)},
        {"label": "Matches", "value": stats["matches"], "percent": int(stats["matches"] / max_count * 100)},
        {"label": "Orders", "value": stats["orders"], "percent": int(stats["orders"] / max_count * 100)},
        {"label": "Users", "value": stats["users"], "percent": int(stats["users"] / max_count * 100)},
    ]
    recent_players = db.execute(
        "SELECT name, sport, joined FROM players ORDER BY id DESC LIMIT 5"
    ).fetchall()
    recent_matches = db.execute(
        "SELECT team_a, team_b, match_date, score_a, score_b FROM matches ORDER BY id DESC LIMIT 5"
    ).fetchall()
    recent_orders = db.execute(
        "SELECT buyer, item, total FROM orders ORDER BY id DESC LIMIT 5"
    ).fetchall()
    return render_template(
        "dashboard.html",
        stats=stats,
        chart=chart,
        recent_players=recent_players,
        recent_matches=recent_matches,
        recent_orders=recent_orders,
        user=current_user(),
    )

@app.route("/demo/seed", methods=["POST"])
@login_required
def demo_seed():
    db = get_db()
    existing = db.execute("SELECT COUNT(*) AS c FROM teams").fetchone()["c"]
    if existing > 0:
        return redirect(url_for("dashboard"))
    teams = [
        ("Bengaluru Blazers", "Cricket", "Coach Rahul"),
        ("Metro Strikers", "Football", "Coach Arjun"),
        ("Hoops United", "Basketball", "Coach Kavya"),
        ("Smash Squad", "Badminton", "Coach Asha"),
    ]
    for name, sport, coach in teams:
        db.execute(
            "INSERT INTO teams (name, sport, coach, created_at) VALUES (?, ?, ?, ?)",
            (name, sport, coach, datetime.now().strftime("%Y-%m-%d %H:%M")),
        )
    db.commit()
    team_rows = db.execute("SELECT id, name, sport FROM teams ORDER BY id").fetchall()
    team_map = {t["sport"]: t["id"] for t in team_rows}
    players = [
        ("Karthik", "Cricket", 21, "9990001111", team_map["Cricket"], 8, 2, 1),
        ("Adithya", "Cricket", 20, "9990002222", team_map["Cricket"], 9, 3, 2),
        ("Rohan", "Football", 22, "9990003333", team_map["Football"], 10, 5, 4),
        ("Vikram", "Football", 23, "9990004444", team_map["Football"], 7, 2, 3),
        ("Neha", "Basketball", 21, "9990005555", team_map["Basketball"], 6, 8, 5),
        ("Anya", "Badminton", 20, "9990006666", team_map["Badminton"], 5, 4, 6),
    ]
    for p in players:
        db.execute(
            "INSERT INTO players (name, sport, age, phone, team_id, matches_played, goals, assists, joined) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], datetime.now().strftime("%Y-%m-%d")),
        )
    db.commit()
    matches = [
        ("Cricket", "Bengaluru Blazers", "Metro Strikers", "2026-03-20", "City Stadium", 189, 172),
        ("Football", "Metro Strikers", "Hoops United", "2026-03-22", "Metro Arena", 2, 1),
        ("Basketball", "Hoops United", "Smash Squad", "2026-03-25", "Indoor Court", 88, 81),
    ]
    for m in matches:
        db.execute(
            "INSERT INTO matches (sport, team_a, team_b, match_date, venue, score_a, score_b, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (m[0], m[1], m[2], m[3], m[4], m[5], m[6], datetime.now().strftime("%Y-%m-%d %H:%M")),
        )
    db.commit()
    orders = [
        ("Akash", "Team Jersey", 2, 499.0),
        ("Sneha", "Cricket Bat", 1, 1299.0),
        ("Vijay", "Football", 3, 799.0),
    ]
    for o in orders:
        total = o[2] * o[3]
        db.execute(
            "INSERT INTO orders (buyer, item, quantity, unit, total, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (o[0], o[1], o[2], o[3], total, datetime.now().strftime("%Y-%m-%d %H:%M")),
        )
    db.commit()
    log_action("demo_seed", "Created demo teams, players, matches, and orders")
    return redirect(url_for("dashboard"))

@app.route("/theme/<name>")
def set_theme(name):
    if name in THEMES:
        session["theme"] = name
    return redirect(request.referrer or url_for("index"))

def csv_response(filename, headers, rows):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(headers)
    writer.writerows(rows)
    output = buffer.getvalue()
    buffer.close()
    response = Response(output, mimetype="text/csv")
    response.headers["Content-Disposition"] = f"attachment; filename={filename}"
    return response

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        confirm = request.form.get("confirm", "").strip()

        if not username or not password:
            error = "Username and password are required."
        elif password != confirm:
            error = "Passwords do not match."
        else:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                    (username, generate_password_hash(password), "user", datetime.now().strftime("%Y-%m-%d %H:%M")),
                )
                db.commit()
                log_action("register", f"username={username}")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                error = "Username already exists."

    return render_template("register.html", error=error)

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        db = get_db()
        user = db.execute("SELECT id, username, password_hash, role FROM users WHERE username = ?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            log_action("login")
            return redirect(url_for("index"))
        error = "Invalid username or password."
    return render_template("login.html", error=error)

@app.route("/logout")
def logout():
    if session.get("username"):
        log_action("logout")
    session.clear()
    return redirect(url_for("index"))

@app.route("/admin/access", methods=["GET", "POST"])
@login_required
def admin_access():
    if session.get("role") != "admin":
        return redirect(url_for("dashboard"))
    error = None
    otp = session.get("admin_otp")
    pin = session.get("admin_pin")
    if otp is None or pin is None:
        otp = f"{secrets.randbelow(900000) + 100000}"
        pin = f"{secrets.randbelow(9000) + 1000}"
        session["admin_otp"] = otp
        session["admin_pin"] = pin
    if request.method == "POST":
        pin = request.form.get("pin", "").strip()
        otp_input = request.form.get("otp", "").strip()
        fingerprint = request.form.get("fingerprint", "")
        if pin == session.get("admin_pin") and otp_input == otp and fingerprint == "on":
            session["panel_access"] = True
            session.pop("admin_otp", None)
            session.pop("admin_pin", None)
            return redirect(url_for("admin_users"))
        error = "Access denied. Check PIN, OTP, and fingerprint."
    return render_template("admin_access.html", error=error, otp=otp, user=current_user())

@app.route("/webauthn/register/options", methods=["POST"])
@login_required
def webauthn_register_options():
    if session.get("role") != "admin":
        return Response(status=403)
    rp_id = request.host.split(":")[0]
    user = current_user()
    options = generate_registration_options(
        rp_id=rp_id,
        rp_name="Sports Hub",
        user_id=str(user["id"]),
        user_name=user["username"],
        user_display_name=user["username"],
        attestation=AttestationConveyancePreference.NONE,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
    )
    session["webauthn_reg_challenge"] = options.challenge
    return Response(options.json, mimetype="application/json")

@app.route("/webauthn/register/verify", methods=["POST"])
@login_required
def webauthn_register_verify():
    if session.get("role") != "admin":
        return Response(status=403)
    data = request.get_json()
    expected_challenge = session.get("webauthn_reg_challenge")
    if not expected_challenge:
        return Response(status=400)
    rp_id = request.host.split(":")[0]
    origin = request.host_url.rstrip("/")
    verification = verify_registration_response(
        credential=data,
        expected_challenge=expected_challenge,
        expected_rp_id=rp_id,
        expected_origin=origin,
        require_user_verification=False,
    )
    db = get_db()
    db.execute(
        "UPDATE users SET webauthn_cred_id = ?, webauthn_pubkey = ?, webauthn_signcount = ? WHERE id = ?",
        (verification.credential_id, verification.credential_public_key, verification.sign_count, session["user_id"]),
    )
    db.commit()
    session.pop("webauthn_reg_challenge", None)
    return Response(status=200)

@app.route("/webauthn/auth/options", methods=["POST"])
@login_required
def webauthn_auth_options():
    if session.get("role") != "admin":
        return Response(status=403)
    db = get_db()
    user = db.execute(
        "SELECT webauthn_cred_id FROM users WHERE id = ?",
        (session["user_id"],),
    ).fetchone()
    if not user or not user["webauthn_cred_id"]:
        return Response(status=400)
    options = generate_authentication_options(
        rp_id=request.host.split(":")[0],
        allow_credentials=[PublicKeyCredentialDescriptor(id=user["webauthn_cred_id"])],
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    session["webauthn_auth_challenge"] = options.challenge
    return Response(options.json, mimetype="application/json")

@app.route("/webauthn/auth/verify", methods=["POST"])
@login_required
def webauthn_auth_verify():
    if session.get("role") != "admin":
        return Response(status=403)
    data = request.get_json()
    expected_challenge = session.get("webauthn_auth_challenge")
    if not expected_challenge:
        return Response(status=400)
    rp_id = request.host.split(":")[0]
    origin = request.host_url.rstrip("/")
    db = get_db()
    user = db.execute(
        "SELECT webauthn_cred_id, webauthn_pubkey, webauthn_signcount FROM users WHERE id = ?",
        (session["user_id"],),
    ).fetchone()
    verification = verify_authentication_response(
        credential=data,
        expected_challenge=expected_challenge,
        expected_rp_id=rp_id,
        expected_origin=origin,
        credential_public_key=user["webauthn_pubkey"],
        credential_current_sign_count=user["webauthn_signcount"] or 0,
        require_user_verification=False,
    )
    db.execute(
        "UPDATE users SET webauthn_signcount = ? WHERE id = ?",
        (verification.new_sign_count, session["user_id"]),
    )
    db.commit()
    session.pop("webauthn_auth_challenge", None)
    session["panel_access"] = True
    return Response(status=200)

@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    error = None
    success = None
    if request.method == "POST":
        current = request.form.get("current", "")
        new_pass = request.form.get("new_pass", "")
        confirm = request.form.get("confirm", "")
        if not new_pass or new_pass != confirm:
            error = "New passwords do not match."
        else:
            db = get_db()
            user = db.execute("SELECT password_hash FROM users WHERE id = ?", (session["user_id"],)).fetchone()
            if user and check_password_hash(user["password_hash"], current):
                db.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (generate_password_hash(new_pass), session["user_id"]),
                )
                db.commit()
                log_action("password_change")
                success = "Password updated."
            else:
                error = "Current password is incorrect."
    return render_template("account.html", error=error, success=success, user=current_user())

@app.route("/admin/users")
@admin_required
def admin_users():
    db = get_db()
    users = db.execute("SELECT id, username, role, created_at FROM users ORDER BY id DESC").fetchall()
    return render_template("admin_users.html", users=users, user=current_user())

@app.route("/admin/users/edit/<int:user_id>", methods=["GET", "POST"])
@admin_required
def admin_edit_user(user_id):
    db = get_db()
    user_row = db.execute(
        "SELECT id, username, role FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    if user_row is None:
        return redirect(url_for("admin_users"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        role = request.form.get("role", "").strip()
        if username and role in ("admin", "user"):
            db.execute(
                "UPDATE users SET username = ?, role = ? WHERE id = ?",
                (username, role, user_id),
            )
            db.commit()
            log_action("user_updated", f"user_id={user_id}, role={role}")
            return redirect(url_for("admin_users"))
    return render_template("edit_user.html", user_row=user_row, user=current_user())

@app.route("/admin/role", methods=["POST"])
@admin_required
def admin_role():
    user_id = request.form.get("user_id", "")
    role = request.form.get("role", "")
    if user_id.isdigit() and role in ("admin", "user"):
        db = get_db()
        db.execute(
            "UPDATE users SET role = ? WHERE id = ?",
            (role, int(user_id)),
        )
        db.commit()
        log_action("role_change", f"user_id={user_id}, role={role}")
    return redirect(url_for("admin_users"))

@app.route("/admin/reset", methods=["POST"])
@admin_required
def admin_reset():
    user_id = request.form.get("user_id", "")
    new_pass = request.form.get("new_pass", "")
    if user_id.isdigit() and new_pass:
        db = get_db()
        db.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_pass), int(user_id)),
        )
        db.commit()
        log_action("admin_reset_password", f"user_id={user_id}")
    return redirect(url_for("admin_users"))

@app.route("/players", methods=["GET", "POST"])
@login_required
def players_page():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        sport = request.form.get("sport", "").strip()
        age = request.form.get("age", "").strip()
        phone = request.form.get("phone", "").strip()
        team_id = request.form.get("team_id", "").strip()

        if name and sport and age.isdigit():
            team_val = int(team_id) if team_id.isdigit() else None
            db = get_db()
            db.execute(
                "INSERT INTO players (name, sport, age, phone, team_id, joined) VALUES (?, ?, ?, ?, ?, ?)",
                (name, sport, int(age), phone, team_val, datetime.now().strftime("%Y-%m-%d")),
            )
            db.commit()
            log_action("player_added", f"name={name}, sport={sport}")
        return redirect(url_for("players_page"))

    db = get_db()
    sport_filter = request.args.get("sport", "").strip()
    players_query = """
        SELECT p.id, p.name, p.sport, p.age, p.phone, p.joined, p.matches_played, p.goals, p.assists, t.name AS team_name
        FROM players p
        LEFT JOIN teams t ON p.team_id = t.id
    """
    params = []
    if sport_filter:
        players_query += " WHERE p.sport = ?"
        params.append(sport_filter)
    players_query += " ORDER BY p.goals DESC, p.assists DESC, p.name ASC"
    players = db.execute(players_query, tuple(params)).fetchall()
    max_players = MAX_PLAYERS.get(sport_filter, None)
    player_rows = []
    for idx, p in enumerate(players):
        status = ""
        if max_players:
            status = "Starter" if idx < max_players else "Sub"
        player_rows.append({**dict(p), "status": status})
    top_goals = db.execute(
        "SELECT name, goals FROM players ORDER BY goals DESC, name ASC LIMIT 5"
    ).fetchall()
    top_assists = db.execute(
        "SELECT name, assists FROM players ORDER BY assists DESC, name ASC LIMIT 5"
    ).fetchall()
    teams = db.execute("SELECT id, name, sport FROM teams ORDER BY name").fetchall()
    return render_template(
        "players.html",
        players=player_rows,
        sports=SPORTS,
        teams=teams,
        top_goals=top_goals,
        top_assists=top_assists,
        sport_filter=sport_filter,
        max_players=max_players,
        user=current_user(),
    )

@app.route("/players/stats", methods=["POST"])
@admin_required
def update_player_stats():
    player_id = request.form.get("player_id", "")
    matches_played = request.form.get("matches_played", "")
    goals = request.form.get("goals", "")
    assists = request.form.get("assists", "")
    if player_id.isdigit() and matches_played.isdigit() and goals.isdigit() and assists.isdigit():
        db = get_db()
        db.execute(
            "UPDATE players SET matches_played = ?, goals = ?, assists = ? WHERE id = ?",
            (int(matches_played), int(goals), int(assists), int(player_id)),
        )
        db.commit()
        log_action("player_stats_update", f"player_id={player_id}")
    return redirect(url_for("players_page"))

@app.route("/players/edit/<int:player_id>", methods=["GET", "POST"])
@admin_required
def edit_player(player_id):
    db = get_db()
    player = db.execute(
        "SELECT id, name, sport, age, phone, team_id FROM players WHERE id = ?",
        (player_id,),
    ).fetchone()
    if player is None:
        return redirect(url_for("players_page"))
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        sport = request.form.get("sport", "").strip()
        age = request.form.get("age", "").strip()
        phone = request.form.get("phone", "").strip()
        team_id = request.form.get("team_id", "").strip()
        team_val = int(team_id) if team_id.isdigit() else None
        if name and sport and age.isdigit():
            db.execute(
                "UPDATE players SET name = ?, sport = ?, age = ?, phone = ?, team_id = ? WHERE id = ?",
                (name, sport, int(age), phone, team_val, player_id),
            )
            db.commit()
            log_action("player_updated", f"player_id={player_id}")
            return redirect(url_for("players_page"))
    teams = db.execute("SELECT id, name, sport FROM teams ORDER BY name").fetchall()
    return render_template("edit_player.html", player=player, teams=teams, sports=SPORTS, user=current_user())

@app.route("/players/delete/<int:player_id>", methods=["POST"])
@admin_required
def delete_player(player_id):
    db = get_db()
    db.execute("DELETE FROM players WHERE id = ?", (player_id,))
    db.commit()
    log_action("player_deleted", f"player_id={player_id}")
    return redirect(url_for("players_page"))

@app.route("/matches", methods=["GET", "POST"])
@login_required
def matches_page():
    if request.method == "POST":
        sport = request.form.get("sport", "").strip()
        team_a = request.form.get("team_a", "").strip()
        team_b = request.form.get("team_b", "").strip()
        match_date = request.form.get("match_date", "").strip()
        venue = request.form.get("venue", "").strip()

        if sport and team_a and team_b and match_date:
            db = get_db()
            db.execute(
                "INSERT INTO matches (sport, team_a, team_b, match_date, venue, score_a, score_b, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (sport, team_a, team_b, match_date, venue, None, None, datetime.now().strftime("%Y-%m-%d %H:%M")),
            )
            db.commit()
            log_action("match_created", f"{sport}: {team_a} vs {team_b} on {match_date}")
        return redirect(url_for("matches_page"))

    db = get_db()
    matches = db.execute(
        "SELECT id, sport, team_a, team_b, match_date, venue, score_a, score_b FROM matches ORDER BY id DESC"
    ).fetchall()
    return render_template("matches.html", matches=matches, sports=SPORTS, user=current_user())

@app.route("/matches/score", methods=["POST"])
@login_required
def update_score():
    match_id = request.form.get("match_id", "")
    score_a = request.form.get("score_a", "")
    score_b = request.form.get("score_b", "")

    if match_id.isdigit() and score_a.isdigit() and score_b.isdigit():
        db = get_db()
        db.execute(
            "UPDATE matches SET score_a = ?, score_b = ? WHERE id = ?",
            (int(score_a), int(score_b), int(match_id)),
        )
        db.commit()
        log_action("score_update", f"match_id={match_id} {score_a}-{score_b}")

    return redirect(url_for("matches_page"))

@app.route("/matches/<int:match_id>")
@login_required
def match_detail(match_id):
    db = get_db()
    match = db.execute(
        "SELECT id, sport, team_a, team_b, match_date, venue, score_a, score_b, created_at FROM matches WHERE id = ?",
        (match_id,),
    ).fetchone()
    if match is None:
        return redirect(url_for("matches_page"))
    events = db.execute(
        "SELECT minute, event_type, player, description, created_at FROM match_events WHERE match_id = ? ORDER BY minute ASC",
        (match_id,),
    ).fetchall()
    return render_template("match_detail.html", match=match, events=events, user=current_user())

@app.route("/matches/edit/<int:match_id>", methods=["GET", "POST"])
@admin_required
def edit_match(match_id):
    db = get_db()
    match = db.execute(
        "SELECT id, sport, team_a, team_b, match_date, venue FROM matches WHERE id = ?",
        (match_id,),
    ).fetchone()
    if match is None:
        return redirect(url_for("matches_page"))
    if request.method == "POST":
        sport = request.form.get("sport", "").strip()
        team_a = request.form.get("team_a", "").strip()
        team_b = request.form.get("team_b", "").strip()
        match_date = request.form.get("match_date", "").strip()
        venue = request.form.get("venue", "").strip()
        if sport and team_a and team_b and match_date:
            db.execute(
                "UPDATE matches SET sport = ?, team_a = ?, team_b = ?, match_date = ?, venue = ? WHERE id = ?",
                (sport, team_a, team_b, match_date, venue, match_id),
            )
            db.commit()
            log_action("match_updated", f"match_id={match_id}")
            return redirect(url_for("matches_page"))
    return render_template("edit_match.html", match=match, sports=SPORTS, user=current_user())

@app.route("/matches/delete/<int:match_id>", methods=["POST"])
@admin_required
def delete_match(match_id):
    db = get_db()
    db.execute("DELETE FROM matches WHERE id = ?", (match_id,))
    db.commit()
    log_action("match_deleted", f"match_id={match_id}")
    return redirect(url_for("matches_page"))

@app.route("/matches/<int:match_id>/events", methods=["POST"])
@login_required
def add_match_event(match_id):
    minute = request.form.get("minute", "").strip()
    event_type = request.form.get("event_type", "").strip()
    player = request.form.get("player", "").strip()
    description = request.form.get("description", "").strip()
    if minute.isdigit() and event_type:
        db = get_db()
        db.execute(
            "INSERT INTO match_events (match_id, minute, event_type, player, description, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (match_id, int(minute), event_type, player, description, datetime.now().strftime("%Y-%m-%d %H:%M")),
        )
        db.commit()
        log_action("match_event_added", f"match_id={match_id}, type={event_type}")
    return redirect(url_for("match_detail", match_id=match_id))

@app.route("/matches/<int:match_id>/events/delete/<int:event_id>", methods=["POST"])
@admin_required
def delete_match_event(match_id, event_id):
    db = get_db()
    db.execute("DELETE FROM match_events WHERE id = ? AND match_id = ?", (event_id, match_id))
    db.commit()
    log_action("match_event_deleted", f"match_id={match_id}, event_id={event_id}")
    return redirect(url_for("match_detail", match_id=match_id))

@app.route("/store", methods=["GET", "POST"])
@login_required
def store_page():
    if request.method == "POST":
        buyer = request.form.get("buyer", "").strip()
        item = request.form.get("item", "").strip()
        quantity = request.form.get("quantity", "").strip()
        price = request.form.get("price", "").strip()

        if buyer and item and quantity.isdigit() and price.replace(".", "", 1).isdigit():
            qty = int(quantity)
            unit = float(price)
            total = qty * unit
            db = get_db()
            db.execute(
                "INSERT INTO orders (buyer, item, quantity, unit, total, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (buyer, item, qty, unit, total, datetime.now().strftime("%Y-%m-%d %H:%M")),
            )
            db.commit()
            log_action("order_created", f"buyer={buyer}, item={item}, total={total}")
        return redirect(url_for("store_page"))

    db = get_db()
    orders = db.execute(
        "SELECT id, buyer, item, quantity, unit, total FROM orders ORDER BY id DESC"
    ).fetchall()
    return render_template("store.html", orders=orders, user=current_user())

@app.route("/orders/edit/<int:order_id>", methods=["GET", "POST"])
@admin_required
def edit_order(order_id):
    db = get_db()
    order = db.execute(
        "SELECT id, buyer, item, quantity, unit FROM orders WHERE id = ?",
        (order_id,),
    ).fetchone()
    if order is None:
        return redirect(url_for("store_page"))
    if request.method == "POST":
        buyer = request.form.get("buyer", "").strip()
        item = request.form.get("item", "").strip()
        quantity = request.form.get("quantity", "").strip()
        unit = request.form.get("unit", "").strip()
        if buyer and item and quantity.isdigit() and unit.replace(".", "", 1).isdigit():
            qty = int(quantity)
            price = float(unit)
            total = qty * price
            db.execute(
                "UPDATE orders SET buyer = ?, item = ?, quantity = ?, unit = ?, total = ? WHERE id = ?",
                (buyer, item, qty, price, total, order_id),
            )
            db.commit()
            log_action("order_updated", f"order_id={order_id}")
            return redirect(url_for("store_page"))
    return render_template("edit_order.html", order=order, user=current_user())

@app.route("/orders/delete/<int:order_id>", methods=["POST"])
@admin_required
def delete_order(order_id):
    db = get_db()
    db.execute("DELETE FROM orders WHERE id = ?", (order_id,))
    db.commit()
    log_action("order_deleted", f"order_id={order_id}")
    return redirect(url_for("store_page"))

@app.route("/teams", methods=["GET", "POST"])
@login_required
def teams_page():
    error = None
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        sport = request.form.get("sport", "").strip()
        coach = request.form.get("coach", "").strip()
        if name and sport:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO teams (name, sport, coach, created_at) VALUES (?, ?, ?, ?)",
                    (name, sport, coach, datetime.now().strftime("%Y-%m-%d %H:%M")),
                )
                db.commit()
                log_action("team_created", f"name={name}, sport={sport}")
                return redirect(url_for("teams_page"))
            except sqlite3.IntegrityError:
                error = "Team name already exists."
        else:
            error = "Team name and sport are required."

    db = get_db()
    teams = db.execute(
        """
        SELECT t.id, t.name, t.sport, t.coach, t.created_at,
               (SELECT COUNT(*) FROM players p WHERE p.team_id = t.id) AS player_count
        FROM teams t
        ORDER BY t.name
        """
    ).fetchall()
    return render_template("teams.html", teams=teams, sports=SPORTS, error=error, user=current_user())

@app.route("/teams/edit/<int:team_id>", methods=["GET", "POST"])
@admin_required
def edit_team(team_id):
    db = get_db()
    team = db.execute(
        "SELECT id, name, sport, coach FROM teams WHERE id = ?",
        (team_id,),
    ).fetchone()
    if team is None:
        return redirect(url_for("teams_page"))
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        sport = request.form.get("sport", "").strip()
        coach = request.form.get("coach", "").strip()
        if name and sport:
            db.execute(
                "UPDATE teams SET name = ?, sport = ?, coach = ? WHERE id = ?",
                (name, sport, coach, team_id),
            )
            db.commit()
            log_action("team_updated", f"team_id={team_id}")
            return redirect(url_for("teams_page"))
    return render_template("edit_team.html", team=team, sports=SPORTS, user=current_user())

@app.route("/teams/delete/<int:team_id>", methods=["POST"])
@admin_required
def delete_team(team_id):
    db = get_db()
    db.execute("DELETE FROM teams WHERE id = ?", (team_id,))
    db.commit()
    log_action("team_deleted", f"team_id={team_id}")
    return redirect(url_for("teams_page"))

@app.route("/standings")
@login_required
def standings_page():
    sport = request.args.get("sport", "").strip()
    db = get_db()
    if not sport:
        sport = SPORTS[0]
    rows = db.execute(
        """
        SELECT team_a, team_b, score_a, score_b
        FROM matches
        WHERE sport = ? AND score_a IS NOT NULL AND score_b IS NOT NULL
        """,
        (sport,),
    ).fetchall()
    table = {}
    for r in rows:
        for team in (r["team_a"], r["team_b"]):
            if team not in table:
                table[team] = {"team": team, "played": 0, "won": 0, "draw": 0, "lost": 0, "points": 0}
        table[r["team_a"]]["played"] += 1
        table[r["team_b"]]["played"] += 1
        if r["score_a"] > r["score_b"]:
            table[r["team_a"]]["won"] += 1
            table[r["team_b"]]["lost"] += 1
            table[r["team_a"]]["points"] += 3
        elif r["score_a"] < r["score_b"]:
            table[r["team_b"]]["won"] += 1
            table[r["team_a"]]["lost"] += 1
            table[r["team_b"]]["points"] += 3
        else:
            table[r["team_a"]]["draw"] += 1
            table[r["team_b"]]["draw"] += 1
            table[r["team_a"]]["points"] += 1
            table[r["team_b"]]["points"] += 1
    standings = sorted(table.values(), key=lambda x: (-x["points"], x["team"]))
    return render_template("standings.html", standings=standings, sport=sport, sports=SPORTS, user=current_user())

@app.route("/reports")
@login_required
def reports_page():
    sport = request.args.get("sport", "").strip()
    date_from = request.args.get("from", "").strip()
    date_to = request.args.get("to", "").strip()
    if not sport:
        sport = SPORTS[0]
    db = get_db()
    match_filters = "sport = ?"
    params = [sport]
    if date_from:
        match_filters += " AND match_date >= ?"
        params.append(date_from)
    if date_to:
        match_filters += " AND match_date <= ?"
        params.append(date_to)
    match_count = db.execute(
        f"SELECT COUNT(*) AS c FROM matches WHERE {match_filters}",
        tuple(params),
    ).fetchone()["c"]
    order_total = db.execute(
        "SELECT COALESCE(SUM(total), 0) AS total FROM orders"
    ).fetchone()["total"]
    player_count = db.execute(
        "SELECT COUNT(*) AS c FROM players WHERE sport = ?",
        (sport,),
    ).fetchone()["c"]
    order_by_day = db.execute(
        """
        SELECT substr(created_at, 1, 10) AS day, SUM(total) AS total
        FROM orders
        GROUP BY day
        ORDER BY day DESC
        LIMIT 7
        """
    ).fetchall()
    chart_labels = [r["day"] for r in order_by_day][::-1]
    chart_values = [float(r["total"]) for r in order_by_day][::-1]
    return render_template(
        "reports.html",
        sports=SPORTS,
        sport=sport,
        date_from=date_from,
        date_to=date_to,
        match_count=match_count,
        order_total=order_total,
        player_count=player_count,
        chart_labels=chart_labels,
        chart_values=chart_values,
        user=current_user(),
    )

@app.route("/reports/pdf")
@login_required
def reports_pdf():
    sport = request.args.get("sport", "").strip()
    if not sport:
        sport = SPORTS[0]
    db = get_db()
    match_count = db.execute(
        "SELECT COUNT(*) AS c FROM matches WHERE sport = ?",
        (sport,),
    ).fetchone()["c"]
    order_total = db.execute(
        "SELECT COALESCE(SUM(total), 0) AS total FROM orders"
    ).fetchone()["total"]
    player_count = db.execute(
        "SELECT COUNT(*) AS c FROM players WHERE sport = ?",
        (sport,),
    ).fetchone()["c"]
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=letter)
    pdf.setFont("Helvetica-Bold", 16)
    pdf.drawString(72, 760, "Sports Hub Report")
    pdf.setFont("Helvetica", 12)
    pdf.drawString(72, 730, f"Sport: {sport}")
    pdf.drawString(72, 710, f"Players: {player_count}")
    pdf.drawString(72, 690, f"Matches: {match_count}")
    pdf.drawString(72, 670, f"Order Total: Rs {order_total:.2f}")
    pdf.drawString(72, 650, f"Generated: {date.today().isoformat()}")
    pdf.showPage()
    pdf.save()
    buffer.seek(0)
    response = Response(buffer.read(), mimetype="application/pdf")
    response.headers["Content-Disposition"] = "attachment; filename=report.pdf"
    return response

@app.route("/admin/audit")
@admin_required
def admin_audit():
    db = get_db()
    logs = db.execute(
        "SELECT actor, action, details, created_at FROM audit_logs ORDER BY id DESC LIMIT 200"
    ).fetchall()
    return render_template("admin_audit.html", logs=logs, user=current_user())

@app.route("/feedback", methods=["GET", "POST"])
def feedback_page():
    error = None
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        rating = request.form.get("rating", "").strip()
        message = request.form.get("message", "").strip()
        if name and rating.isdigit() and message:
            db = get_db()
            db.execute(
                "INSERT INTO feedback (name, email, rating, message, created_at) VALUES (?, ?, ?, ?, ?)",
                (name, email, int(rating), message, datetime.now().strftime("%Y-%m-%d %H:%M")),
            )
            db.commit()
            return redirect(url_for("feedback_page"))
        error = "Please fill all required fields."
    db = get_db()
    feedbacks = db.execute(
        "SELECT id, name, rating, message, created_at FROM feedback ORDER BY id DESC LIMIT 20"
    ).fetchall()
    return render_template("feedback.html", feedbacks=feedbacks, error=error, user=current_user())

@app.route("/feedback/delete/<int:feedback_id>", methods=["POST"])
@admin_required
def delete_feedback(feedback_id):
    db = get_db()
    db.execute("DELETE FROM feedback WHERE id = ?", (feedback_id,))
    db.commit()
    log_action("feedback_deleted", f"feedback_id={feedback_id}")
    return redirect(url_for("feedback_page"))

@app.route("/export/players")
@login_required
def export_players():
    db = get_db()
    rows = db.execute(
        """
        SELECT p.name, p.sport, p.age, p.phone, p.joined, t.name AS team_name
        FROM players p
        LEFT JOIN teams t ON p.team_id = t.id
        ORDER BY p.id DESC
        """
    ).fetchall()
    data = [(r["name"], r["sport"], r["age"], r["phone"], r["team_name"], r["joined"]) for r in rows]
    return csv_response("players.csv", ["Name", "Sport", "Age", "Phone", "Team", "Joined"], data)

@app.route("/export/matches")
@login_required
def export_matches():
    db = get_db()
    rows = db.execute(
        "SELECT sport, team_a, team_b, match_date, venue, score_a, score_b FROM matches ORDER BY id DESC"
    ).fetchall()
    data = [(r["sport"], r["team_a"], r["team_b"], r["match_date"], r["venue"], r["score_a"], r["score_b"]) for r in rows]
    return csv_response(
        "matches.csv",
        ["Sport", "Team A", "Team B", "Date", "Venue", "Score A", "Score B"],
        data,
    )

@app.route("/export/orders")
@login_required
def export_orders():
    db = get_db()
    rows = db.execute(
        "SELECT buyer, item, quantity, unit, total, created_at FROM orders ORDER BY id DESC"
    ).fetchall()
    data = [(r["buyer"], r["item"], r["quantity"], r["unit"], r["total"], r["created_at"]) for r in rows]
    return csv_response(
        "orders.csv",
        ["Buyer", "Item", "Quantity", "Unit", "Total", "Created At"],
        data,
    )

@app.route("/export/audit")
@admin_required
def export_audit():
    db = get_db()
    rows = db.execute(
        "SELECT actor, action, details, created_at FROM audit_logs ORDER BY id DESC"
    ).fetchall()
    data = [(r["actor"], r["action"], r["details"], r["created_at"]) for r in rows]
    return csv_response(
        "audit_logs.csv",
        ["Actor", "Action", "Details", "Created At"],
        data,
    )

with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(debug=True)
