"""
Shared Flask extension instances.

Kept in their own module (instead of inside app.py) so that both
app.py and api/routes.py can import them without causing circular
imports.
"""
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager

db = SQLAlchemy()
login_manager = LoginManager()
login_manager.login_view = "login"
login_manager.login_message_category = "warning"
