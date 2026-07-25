# Flask RBAC + Admin Panel + REST API

A full-stack Flask application demonstrating:

- **Role-Based Access Control (RBAC)** — two roles, `admin` and `user`
- **Session-based web UI** — login, registration, dashboards (Flask-Login)
- **Admin panel** — view stats, list/edit/delete users, promote/demote roles
- **REST API** — JWT-secured JSON endpoints for programmatic access

## Project Structure

```
python-fullstack-task4/
├── app.py                 # App factory, session auth, admin panel routes
├── extensions.py          # Shared db / login_manager instances
├── models.py               # User model (RBAC fields + password hashing)
├── decorators.py          # @admin_required, @token_required, @token_admin_required
├── database.db            # SQLite database (auto-created on first run)
├── requirements.txt
├── templates/              # Jinja2 templates
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── admin_dashboard.html
│   ├── users.html
│   ├── edit_user.html
│   └── error.html
├── static/
│   ├── css/style.css
│   ├── js/script.js
│   └── images/
└── api/
    ├── __init__.py
    └── routes.py           # REST API blueprint (JWT auth)
```

## Setup

```bash
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

The app runs at `http://127.0.0.1:5000`. On first run it creates `database.db`
and a default admin account:

| Username | Password    |
|----------|-------------|
| `admin`  | `Admin@123` |

**Change this password immediately** (or set `DEFAULT_ADMIN_USERNAME` /
`DEFAULT_ADMIN_EMAIL` / `DEFAULT_ADMIN_PASSWORD` env vars before the first
run). Also set a real `SECRET_KEY` env var in production.

## Roles

| Role  | Can do |
|-------|--------|
| `user`  | View their own dashboard/profile |
| `admin` | Everything a user can, plus: view admin dashboard, list/create/edit/delete any user, change roles, activate/deactivate accounts |

New public registrations always get the `user` role. Only an existing admin
can promote another account to `admin` (via the "Manage Users" panel or the
REST API). Admins cannot change their own role or deactivate their own
account, to avoid accidental lockout, and cannot delete themselves.

## Web Routes

| Route | Access |
|---|---|
| `/register`, `/login`, `/logout` | Public |
| `/dashboard` | Logged-in users |
| `/admin/dashboard` | Admins only |
| `/admin/users` | Admins only |
| `/admin/users/<id>/edit` | Admins only |
| `/admin/users/<id>/delete` (POST) | Admins only |

Unauthorized access to admin routes returns **403 Forbidden**.

## REST API

Base path: `/api`. Auth is via **JWT bearer tokens** (independent of the
session cookie used by the web UI), valid for 8 hours.

### 1. Get a token

```bash
curl -X POST http://127.0.0.1:5000/api/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "Admin@123"}'
```

Response:
```json
{ "token": "<jwt>", "user": { "id": 1, "username": "admin", "role": "admin", ... } }
```

### 2. Call protected endpoints

Add the header `Authorization: Bearer <token>` to every request below.

| Method | Endpoint | Access | Description |
|---|---|---|---|
| GET | `/api/profile` | Any authenticated user | Get your own profile |
| GET | `/api/users` | Admin | List all users |
| POST | `/api/users` | Admin | Create a user |
| GET | `/api/users/<id>` | Admin, or the user themselves | Get one user |
| PUT | `/api/users/<id>` | Admin, or the user themselves* | Update a user |
| DELETE | `/api/users/<id>` | Admin | Delete a user |

\* Non-admins may only update their own `email`/`password`; only admins may
change `role` or `is_active`.

Example — create a user as admin:

```bash
curl -X POST http://127.0.0.1:5000/api/users \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"username": "jane", "email": "jane@example.com", "password": "secret123", "role": "user"}'
```

Example — list users:

```bash
curl http://127.0.0.1:5000/api/users -H "Authorization: Bearer <token>"
```

## Security Notes

- Passwords are hashed with Werkzeug's `generate_password_hash` (PBKDF2).
- JWTs are signed with `app.config["SECRET_KEY"]` — set a strong secret via
  the `SECRET_KEY` environment variable in production.
- Session cookies (web UI) and JWTs (API) are independent; logging out of
  the web UI does not revoke previously issued API tokens (they simply
  expire after 8 hours). For production use, consider a token blocklist if
  immediate revocation is required.
- CSRF protection is not included for the HTML forms in this scaffold — add
  `Flask-WTF`/`flask_wtf.CSRFProtect` before deploying publicly.
