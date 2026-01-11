from flask import Flask, redirect, url_for
from flask_login import LoginManager
from flask_migrate import Migrate
import secrets

from models import db, User

from auth import auth as auth_blueprint
from password_generator import password_generator

app = Flask(__name__)
app.secret_key = secrets.token_urlsafe(16)

# --- DB ---
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///db.sqlite'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db.init_app(app)

migrate = Migrate(app, db)

# --- LOGIN ---
login_manager = LoginManager()
login_manager.login_view = 'auth.login'
login_manager.init_app(app)

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

# --- BLUEPRINTS ---
app.register_blueprint(auth_blueprint)
app.register_blueprint(password_generator, url_prefix='/generator')

# --- ROOT ---
@app.route('/')
def root():
    return redirect(url_for('password_generator.index'))

if __name__ == '__main__':
    app.run(debug=True)