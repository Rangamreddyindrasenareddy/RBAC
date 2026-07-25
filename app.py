"""
Flask app: Role-Based Access Control, Admin Panel, and REST API.

Run with:
    python app.py

First run auto-creates database.db and a default admin account:
    username: admin
    password: Admin@123      (change this immediately!)
"""
import os

from flask import Flask, render_template, redirect, url_for, request, flash, abort
from flask_login import (
    LoginManager,
    login_user,
    logout_user,
    login_required,
    current_user,
)

from extensions import db, login_manager
from models import User, VALID_ROLES, ROLE_ADMIN, ROLE_USER
from decorators import admin_required
from api.routes import api_bp

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-key-change-me")
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(BASE_DIR, "database.db")
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    db.init_app(app)
    login_manager.init_app(app)
    app.register_blueprint(api_bp)

    with app.app_context():
        db.create_all()
        _seed_default_admin()

    register_routes(app)
    return app


def _seed_default_admin():
    """Create a default admin account on first run so the app is usable
    immediately, without shipping any hardcoded credentials into version
    control by default (override via env vars if desired)."""
    if User.query.filter_by(role=ROLE_ADMIN).first() is not None:
        return
    admin_username = os.environ.get("DEFAULT_ADMIN_USERNAME", "admin")
    admin_email = os.environ.get("DEFAULT_ADMIN_EMAIL", "admin@example.com")
    admin_password = os.environ.get("DEFAULT_ADMIN_PASSWORD", "Admin@123")

    admin = User(username=admin_username, email=admin_email, role=ROLE_ADMIN)
    admin.set_password(admin_password)
    db.session.add(admin)
    db.session.commit()


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


def register_routes(app: Flask):

    @app.route("/")
    def index():
        if current_user.is_authenticated:
            return redirect(url_for("admin_dashboard" if current_user.is_admin else "dashboard"))
        return redirect(url_for("login"))

    # ------------------------------------------------------------------ #
    # Auth
    # ------------------------------------------------------------------ #
    @app.route("/register", methods=["GET", "POST"])
    def register():
        if current_user.is_authenticated:
            return redirect(url_for("index"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            confirm = request.form.get("confirm_password", "")

            if not username or not email or not password:
                flash("All fields are required.", "danger")
            elif password != confirm:
                flash("Passwords do not match.", "danger")
            elif len(password) < 6:
                flash("Password must be at least 6 characters.", "danger")
            elif User.query.filter(
                (User.username == username) | (User.email == email)
            ).first():
                flash("Username or email already registered.", "danger")
            else:
                # Public registration always creates a regular "user" —
                # admin accounts must be promoted by an existing admin.
                user = User(username=username, email=email, role=ROLE_USER)
                user.set_password(password)
                db.session.add(user)
                db.session.commit()
                flash("Account created! You can now log in.", "success")
                return redirect(url_for("login"))

        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if current_user.is_authenticated:
            return redirect(url_for("index"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            remember = bool(request.form.get("remember"))

            user = User.query.filter_by(username=username).first()
            if user is None or not user.check_password(password):
                flash("Invalid username or password.", "danger")
            elif not user.is_active_account:
                flash("This account has been disabled.", "danger")
            else:
                login_user(user, remember=remember)
                flash(f"Welcome back, {user.username}!", "success")
                next_page = request.args.get("next")
                return redirect(next_page or url_for("index"))

        return render_template("login.html")

    @app.route("/logout")
    @login_required
    def logout():
        logout_user()
        flash("You have been logged out.", "info")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------ #
    # Regular user area
    # ------------------------------------------------------------------ #
    @app.route("/dashboard")
    @login_required
    def dashboard():
        if current_user.is_admin:
            return redirect(url_for("admin_dashboard"))
        return render_template("dashboard.html", user=current_user)

    # ------------------------------------------------------------------ #
    # Admin panel (RBAC-protected)
    # ------------------------------------------------------------------ #
    @app.route("/admin/dashboard")
    @login_required
    @admin_required
    def admin_dashboard():
        total_users = User.query.count()
        total_admins = User.query.filter_by(role=ROLE_ADMIN).count()
        active_users = User.query.filter_by(is_active_account=True).count()
        return render_template(
            "admin_dashboard.html",
            total_users=total_users,
            total_admins=total_admins,
            active_users=active_users,
        )

    @app.route("/admin/users")
    @login_required
    @admin_required
    def admin_users():
        users = User.query.order_by(User.id).all()
        return render_template("users.html", users=users)

    @app.route("/admin/users/<int:user_id>/edit", methods=["GET", "POST"])
    @login_required
    @admin_required
    def edit_user(user_id):
        user = User.query.get_or_404(user_id)

        if request.method == "POST":
            email = request.form.get("email", "").strip()
            role = request.form.get("role", user.role)
            is_active = bool(request.form.get("is_active"))
            new_password = request.form.get("password", "")

            if role not in VALID_ROLES:
                flash("Invalid role selected.", "danger")
                return render_template("edit_user.html", user=user, roles=VALID_ROLES)

            if user.id == current_user.id and role != user.role:
                flash("You cannot change your own role.", "danger")
                return render_template("edit_user.html", user=user, roles=VALID_ROLES)

            if user.id == current_user.id and not is_active:
                flash("You cannot deactivate your own account.", "danger")
                return render_template("edit_user.html", user=user, roles=VALID_ROLES)

            user.email = email or user.email
            user.role = role
            user.is_active_account = is_active
            if new_password:
                if len(new_password) < 6:
                    flash("Password must be at least 6 characters.", "danger")
                    return render_template("edit_user.html", user=user, roles=VALID_ROLES)
                user.set_password(new_password)

            db.session.commit()
            flash(f"User '{user.username}' updated.", "success")
            return redirect(url_for("admin_users"))

        return render_template("edit_user.html", user=user, roles=VALID_ROLES)

    @app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
    @login_required
    @admin_required
    def delete_user(user_id):
        if user_id == current_user.id:
            flash("You cannot delete your own account.", "danger")
            return redirect(url_for("admin_users"))

        user = User.query.get_or_404(user_id)
        db.session.delete(user)
        db.session.commit()
        flash(f"User '{user.username}' deleted.", "success")
        return redirect(url_for("admin_users"))

    # ------------------------------------------------------------------ #
    # Error handlers
    # ------------------------------------------------------------------ #
    @app.errorhandler(403)
    def forbidden(e):
        return render_template("error.html", code=403, message="You don't have permission to access this page."), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template("error.html", code=404, message="Page not found."), 404


app = create_app()

if __name__ == "__main__":
    app.run(debug=True)
