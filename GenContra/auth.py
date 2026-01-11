#verificacion de contraseñas

from flask import Blueprint, render_template, redirect, url_for, request, flash
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import login_user, logout_user, login_required
from models import db, User

# Creamos un "Blueprint" (un módulo) llamado auth
auth = Blueprint('auth', __name__)

@auth.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        user = User.query.filter_by(username=username).first()
        
        # Verificamos contraseña
        if user and check_password_hash(user.password, password):
            login_user(user)
            # return redirect(url_for('index'))
            return redirect(url_for('password_generator.index'))

        else:
            flash('Usuario o contraseña incorrectos.')
            
    return render_template('login.html')

@auth.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        user = User.query.filter_by(username=username).first()
        
        if user:
            flash('El nombre de usuario ya existe.')
            return redirect(url_for('auth.register'))
        
        # Guardamos contraseña encriptada (seguridad)
        new_user = User(username=username, password=generate_password_hash(password, method='scrypt'))
        
        db.session.add(new_user)
        db.session.commit()
        
        flash('Cuenta creada. Inicia sesión.')
        return redirect(url_for('auth.login'))
        
    return render_template('register.html')

@auth.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('auth.login'))