# Authentication Flask configuration:
# environment variables supply the database URL and session secret, while SQLAlchemy
# tracking and cookie behavior keep sessions and database state predictable.
import os


class Config:
    SQLALCHEMY_DATABASE_URI = os.environ["DATABASE_URL"]
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    SECRET_KEY = os.environ["SECRET_KEY"]

    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    
    WTF_CSRF_ENABLED = True
# Authentication configuration: reads database, secrets, and Flask settings from the environment.