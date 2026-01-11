#datos a guardar

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

# Inicializamos la herramienta de base de datos
db = SQLAlchemy()

# Definimos la "tabla" de usuarios
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

    passwords = db.relationship('SavedPassword', backref='user', lazy=True)
    history = db.relationship('PasswordHistory', backref='user', lazy=True)

class SavedPassword(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(150), nullable=False)
    password = db.Column(db.String(300), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

class PasswordHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    password = db.Column(db.String(300), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)