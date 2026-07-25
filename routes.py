"""
REST API for the application.

Auth model: stateless JWT bearer tokens (separate from the
session-cookie auth used by the HTML pages). Obtain a token from
POST /api/login, then send it as:

    Authorization: Bearer <token>

Endpoints
---------
POST   /api/login             -> get a JWT token
GET    /api/profile           -> current authenticated user's info
GET    /api/users             -> [admin] list all users
POST   /api/users             -> [admin] create a user
GET    /api/users/<id>        -> [admin or self] get one user
PUT    /api/users/<id>        -> [admin or self] update a user
DELETE /api/users/<id>        -> [admin] delete a user
"""
from datetime import datetime, timedelta, timezone

import jwt
from flask import Blueprint, current_app, jsonify, request

from decorators import token_required, token_admin_required
from extensions import db
from models import User, VALID_ROLES, ROLE_USER

api_bp = Blueprint("api", __name__, url_prefix="/api")


def _make_token(user: User) -> str:
    payload = {
        "user_id": user.id,
        "role": user.role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=8),
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, current_app.config["SECRET_KEY"], algorithm="HS256")


@api_bp.post("/login")
def api_login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    user = User.query.filter_by(username=username).first()
    if user is None or not user.check_password(password):
        return jsonify({"error": "Invalid credentials"}), 401
    if not user.is_active_account:
        return jsonify({"error": "Account is disabled"}), 403

    token = _make_token(user)
    return jsonify({"token": token, "user": user.to_dict()}), 200


@api_bp.get("/profile")
@token_required
def api_profile(current_api_user):
    return jsonify(current_api_user.to_dict())


@api_bp.get("/users")
@token_admin_required
def api_list_users(current_api_user):
    users = User.query.order_by(User.id).all()
    return jsonify([u.to_dict() for u in users])


@api_bp.post("/users")
@token_admin_required
def api_create_user(current_api_user):
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    email = data.get("email", "").strip()
    password = data.get("password", "")
    role = data.get("role", ROLE_USER)

    if not username or not email or not password:
        return jsonify({"error": "username, email and password are required"}), 400
    if role not in VALID_ROLES:
        return jsonify({"error": f"role must be one of {VALID_ROLES}"}), 400
    if User.query.filter((User.username == username) | (User.email == email)).first():
        return jsonify({"error": "username or email already exists"}), 409

    user = User(username=username, email=email, role=role)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    return jsonify(user.to_dict()), 201


def _get_user_or_404(user_id):
    user = User.query.get(user_id)
    if user is None:
        return None
    return user


@api_bp.get("/users/<int:user_id>")
@token_required
def api_get_user(current_api_user, user_id):
    if not current_api_user.is_admin and current_api_user.id != user_id:
        return jsonify({"error": "Forbidden"}), 403
    user = _get_user_or_404(user_id)
    if user is None:
        return jsonify({"error": "User not found"}), 404
    return jsonify(user.to_dict())


@api_bp.put("/users/<int:user_id>")
@token_required
def api_update_user(current_api_user, user_id):
    if not current_api_user.is_admin and current_api_user.id != user_id:
        return jsonify({"error": "Forbidden"}), 403

    user = _get_user_or_404(user_id)
    if user is None:
        return jsonify({"error": "User not found"}), 404

    data = request.get_json(silent=True) or {}

    if "email" in data and data["email"]:
        user.email = data["email"].strip()
    if "password" in data and data["password"]:
        user.set_password(data["password"])

    # Only admins may change role / active status, and never their own role
    # (prevents an admin from locking themselves out).
    if current_api_user.is_admin:
        if "role" in data and data["role"] in VALID_ROLES:
            if user.id == current_api_user.id and data["role"] != user.role:
                return jsonify({"error": "Admins cannot change their own role"}), 400
            user.role = data["role"]
        if "is_active" in data:
            user.is_active_account = bool(data["is_active"])

    db.session.commit()
    return jsonify(user.to_dict())


@api_bp.delete("/users/<int:user_id>")
@token_admin_required
def api_delete_user(current_api_user, user_id):
    if user_id == current_api_user.id:
        return jsonify({"error": "You cannot delete your own account"}), 400

    user = _get_user_or_404(user_id)
    if user is None:
        return jsonify({"error": "User not found"}), 404

    db.session.delete(user)
    db.session.commit()
    return jsonify({"message": f"User {user_id} deleted"}), 200
