from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from authlib.integrations.flask_oauth2 import AuthorizationServer

db = SQLAlchemy()
migrate = Migrate()
authorization_server = AuthorizationServer()
# Shared authentication extensions: database, migrations, and OAuth server initialization.