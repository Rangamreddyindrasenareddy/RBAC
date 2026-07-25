"""
Reusable decorators for Role-Based Access Control.

`admin_required` protects normal Flask (session-based) routes.
`token_required` / `token_role_required` protect the JSON REST API,
which authenticates via a JWT bearer token instead of a session
cookie.
"""
from functools import wraps

import jwt
from flask import current_app, jsonify, request, abort
from flask_login import current_user

from models import User


def admin_required(view_func):
    """Restrict a session-based (HTML) route to admins only."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            abort(401)
        if not current_user.is_admin:
            abort(403)
        return view_func(*args, **kwargs)

    return wrapped


def _get_token_from_header():
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header.split(" ", 1)[1].strip()
    return None


def token_required(view_func):
    """Require a valid JWT bearer token for a REST API endpoint.

    On success, the decoded User instance is passed as the first
    positional argument (`current_api_user`) to the wrapped view.
    """

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        token = _get_token_from_header()
        if not token:
            return jsonify({"error": "Missing bearer token"}), 401
        try:
            payload = jwt.decode(
                token, current_app.config["SECRET_KEY"], algorithms=["HS256"]
            )
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token has expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401

        user = User.query.get(payload.get("user_id"))
        if user is None or not user.is_active_account:
            return jsonify({"error": "User not found or inactive"}), 401

        return view_func(user, *args, **kwargs)

    return wrapped


def token_admin_required(view_func):
    """Require a valid JWT bearer token AND an admin role."""

    @wraps(view_func)
    @token_required
    def wrapped(current_api_user, *args, **kwargs):
        if not current_api_user.is_admin:
            return jsonify({"error": "Admin privileges required"}), 403
        return view_func(current_api_user, *args, **kwargs)

    return wrapped
