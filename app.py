import hashlib
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

import requests
from dotenv import load_dotenv
from flask import Flask, flash, redirect, render_template, request, session, url_for
from flask_wtf import FlaskForm
from werkzeug.security import check_password_hash, generate_password_hash
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo, Length, ValidationError

PROJECT_DIR = Path(__file__).resolve().parent
load_dotenv(PROJECT_DIR / ".env")

DATABASE_PATH = PROJECT_DIR / os.getenv("DATABASE_PATH", "users.db")
RECAPTCHA_SITE_KEY = os.getenv("RECAPTCHA_SITE_KEY", "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI")
RECAPTCHA_SECRET_KEY = os.getenv("RECAPTCHA_SECRET_KEY", "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv("FLASK_SECRET_KEY") or os.urandom(32),
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=20),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("SESSION_COOKIE_SECURE", "False").lower() in {"true", "1", "yes"},
)

PASSWORD_POLICY = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,}$")
LOCKOUT_THRESHOLD = 5
LOCKOUT_PERIOD = timedelta(minutes=15)
RESET_TOKEN_EXPIRATION = timedelta(hours=1)


class FormBase(FlaskForm):
    pass


class EmailMixin:
    email = StringField(
        "Correo electrónico",
        validators=[
            DataRequired("El correo es obligatorio."),
            Length(max=255),
            Email(message="Introduce un correo válido."),
        ],
    )


class PasswordMixin:
    password = PasswordField(
        "Contraseña",
        validators=[
            DataRequired("La contraseña es obligatoria."),
            Length(min=10, message="La contraseña debe tener al menos 10 caracteres."),
        ],
    )

    def validate_password(self, field):
        if not PASSWORD_POLICY.match(field.data):
            raise ValidationError(
                "La contraseña debe tener mínimo 10 caracteres, incluir mayúsculas, minúsculas, números y símbolos."
            )


class LoginForm(FormBase, EmailMixin, PasswordMixin):
    submit = SubmitField("Ingresar")


class RegisterForm(FormBase, EmailMixin, PasswordMixin):
    confirm_password = PasswordField(
        "Confirmar contraseña",
        validators=[
            DataRequired("Confirma tu contraseña."),
            EqualTo("password", message="Las contraseñas deben coincidir."),
        ],
    )
    submit = SubmitField("Crear cuenta")


class ForgotPasswordForm(FormBase, EmailMixin):
    submit = SubmitField("Enviar enlace")


class ResetPasswordForm(FormBase, PasswordMixin):
    confirm_password = PasswordField(
        "Confirmar nueva contraseña",
        validators=[
            DataRequired("Confirma tu contraseña."),
            EqualTo("password", message="Las contraseñas deben coincidir."),
        ],
    )
    submit = SubmitField("Actualizar contraseña")


def get_db_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def execute_query(sql: str, parameters: tuple = (), commit: bool = False):
    with get_db_connection() as db:
        cursor = db.execute(sql, parameters)
        if commit:
            db.commit()
        return cursor


def init_db():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    execute_query(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_login_at TEXT,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT,
            reset_token_hash TEXT,
            reset_token_expires TEXT
        )
        """,
        commit=True,
    )
    execute_query(
        "INSERT OR IGNORE INTO users (email, password_hash) VALUES (?, ?)",
        ("admin@example.com", generate_password_hash("Admin#2026Segura")),
        commit=True,
    )


def hash_token(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def normalize_email(value: str) -> str:
    return value.lower().strip()


def verify_recaptcha(response_token: str) -> dict:
    if not response_token:
        return {"success": False, "error-codes": ["missing-input-response"]}

    payload = {
        "secret": RECAPTCHA_SECRET_KEY,
        "response": response_token,
        "remoteip": request.remote_addr,
    }
    try:
        response = requests.post("https://www.google.com/recaptcha/api/siteverify", data=payload, timeout=10)
        response.raise_for_status()
        return response.json()
    except requests.RequestException:
        return {"success": False, "error-codes": ["recaptcha-unavailable"]}


def get_user_by_email(email: str):
    return execute_query("SELECT * FROM users WHERE email = ?", (normalize_email(email),)).fetchone()


def create_user(email: str, password: str):
    execute_query(
        "INSERT INTO users (email, password_hash) VALUES (?, ?)",
        (normalize_email(email), generate_password_hash(password)),
        commit=True,
    )


def update_user(user_id: int, **fields):
    assignments = ", ".join(f"{key} = ?" for key in fields)
    execute_query(
        f"UPDATE users SET {assignments} WHERE id = ?",
        tuple(fields.values()) + (user_id,),
        commit=True,
    )


def get_user_by_reset_token(token: str):
    token_hash = hash_token(token)
    now = datetime.utcnow().isoformat()
    return execute_query(
        "SELECT * FROM users WHERE reset_token_hash = ? AND reset_token_expires > ?",
        (token_hash, now),
    ).fetchone()


def create_reset_token(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    update_user(
        user_id,
        reset_token_hash=hash_token(token),
        reset_token_expires=(datetime.utcnow() + RESET_TOKEN_EXPIRATION).isoformat(),
    )
    return token


def lock_account(user_id: int):
    update_user(
        user_id,
        failed_attempts=LOCKOUT_THRESHOLD,
        locked_until=(datetime.utcnow() + LOCKOUT_PERIOD).isoformat(),
    )


def reset_failed_login(user_id: int):
    update_user(user_id, failed_attempts=0, locked_until=None)


def is_account_locked(user) -> bool:
    locked_until = user["locked_until"]
    return bool(locked_until and datetime.fromisoformat(locked_until) > datetime.utcnow())


def render_auth_template(template_name: str, form, **context):
    return render_template(template_name, form=form, site_key=RECAPTCHA_SITE_KEY, **context)


def require_recaptcha() -> bool:
    result = verify_recaptcha(request.form.get("g-recaptcha-response", ""))
    if not result.get("success"):
        flash("Error en reCAPTCHA. Por favor inténtalo nuevamente.", "error")
        return False
    return True


@app.route("/", methods=["GET", "POST"])
def login():
    if session.get("user_email"):
        return redirect(url_for("dashboard"))

    form = LoginForm()
    if form.validate_on_submit():
        if not require_recaptcha():
            return render_auth_template("login.html", form)

        user = get_user_by_email(form.email.data)
        if user and is_account_locked(user):
            flash("Cuenta bloqueada temporalmente. Intenta de nuevo más tarde.", "error")
            return render_auth_template("login.html", form)

        if user and check_password_hash(user["password_hash"], form.password.data):
            reset_failed_login(user["id"])
            update_user(user["id"], last_login_at=datetime.utcnow().isoformat())
            session.permanent = True
            session["user_email"] = user["email"]
            session["user_id"] = user["id"]
            flash("Inicio de sesión exitoso.", "success")
            return redirect(url_for("dashboard"))

        if user:
            failed_attempts = user["failed_attempts"] + 1
            if failed_attempts >= LOCKOUT_THRESHOLD:
                lock_account(user["id"])
                flash("Has alcanzado el límite de intentos. La cuenta queda bloqueada temporalmente.", "error")
            else:
                update_user(user["id"], failed_attempts=failed_attempts)
                flash("Correo o contraseña incorrectos. Revisa tus datos e intenta nuevamente.", "error")
        else:
            flash("Correo o contraseña incorrectos. Revisa tus datos e intenta nuevamente.", "error")

    return render_auth_template("login.html", form)


@app.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user_email"):
        return redirect(url_for("dashboard"))

    form = RegisterForm()
    if form.validate_on_submit():
        if not require_recaptcha():
            return render_auth_template("register.html", form)

        email = normalize_email(form.email.data)
        if get_user_by_email(email):
            flash("Ya existe una cuenta con ese correo.", "error")
            return render_auth_template("register.html", form)

        create_user(email, form.password.data)
        flash("Registro exitoso. Ya puedes iniciar sesión.", "success")
        return redirect(url_for("login"))

    return render_auth_template("register.html", form)


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if session.get("user_email"):
        return redirect(url_for("dashboard"))

    form = ForgotPasswordForm()
    reset_link = None
    if form.validate_on_submit():
        if not require_recaptcha():
            return render_auth_template("forgot_password.html", form, reset_link=reset_link)

        user = get_user_by_email(form.email.data)
        if user:
            reset_link = url_for("reset_password", token=create_reset_token(user["id"]), _external=True)
            flash("Solicitud recibida. Revisa tu correo para continuar con la recuperación.", "success")
        else:
            flash("Si el correo existe, recibirás un enlace de recuperación en tu bandeja de entrada.", "info")

    return render_auth_template("forgot_password.html", form, reset_link=reset_link)


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    if session.get("user_email"):
        return redirect(url_for("dashboard"))

    user = get_user_by_reset_token(token)
    if not user:
        flash("El enlace de recuperación no es válido o ha expirado.", "error")
        return redirect(url_for("login"))

    form = ResetPasswordForm()
    if form.validate_on_submit():
        if not require_recaptcha():
            return render_auth_template("reset_password.html", form, token=token)

        update_user(
            user["id"],
            password_hash=generate_password_hash(form.password.data),
            reset_token_hash=None,
            reset_token_expires=None,
        )
        flash("Contraseña actualizada. Ya puedes iniciar sesión con tu nueva contraseña.", "success")
        return redirect(url_for("login"))

    return render_auth_template("reset_password.html", form, token=token)


@app.route("/dashboard")
def dashboard():
    if not session.get("user_email"):
        flash("Debes iniciar sesión para acceder al dashboard.", "error")
        return redirect(url_for("login"))

    return render_template("dashboard.html", email=session["user_email"])


@app.route("/logout")
def logout():
    session.clear()
    flash("Has cerrado sesión correctamente.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)
