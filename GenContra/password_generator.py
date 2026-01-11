from flask import Blueprint, request, render_template, render_template_string, redirect, url_for, flash, send_file
from flask_login import login_required, current_user, logout_user
import secrets, string, io, random
from security import encrypt, decrypt
from models import db, SavedPassword, PasswordHistory
import datetime

password_generator = Blueprint('password_generator', __name__)

CHAR_SETS = {
    'mayusculas': string.ascii_uppercase,
    'minusculas': string.ascii_lowercase,
    'numeros': string.digits,
    'simbolos': '!@#$%^&*()-_=+[]{};:,.<>/?'
}

TIPOS_LABELS = {
    'mayusculas': 'Mayúsculas',
    'minusculas': 'Minúsculas',
    'numeros': 'Números',
    'simbolos': 'Símbolos'
}

# Small list of common words to avoid (extendable)
COMMON_WORDS = {
    'password','pass','12345','123456','qwerty','admin','welcome','user','login','letmein','secret',
    'abc123','iloveyou','monkey','dragon'
}

# HTML template
TEMPLATE = """
<!doctype html>
<html lang="es">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Generador Seguro de Contraseñas</title>
    
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.5/font/bootstrap-icons.css">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600&display=swap" rel="stylesheet">

    <style>
        body {
            font-family: 'Inter', sans-serif;
            background: linear-gradient(135deg, #f5f7fa 0%, #c3cfe2 100%);
            min-height: 100vh;
        }
        .card {
            border: none;
            border-radius: 1rem;
        }
        .form-check-input:checked {
            background-color: #0d6efd;
            border-color: #0d6efd;
        }
    </style>
</head>
<body class="d-flex align-items-center py-5">

    <div class="container">
        <div class="card shadow-lg mx-auto" style="max-width: 700px;">
            <div class="card-header bg-white border-0 pt-4 pb-0 text-center">
                <h2 class="fw-bold text-primary">
                    <i class="bi bi-shield-lock-fill"></i> GenContra
                </h2>
                <p class="text-muted small">Crea contraseñas robustas, seguras y aleatorias.</p>
            </div>

            <div class="card-body p-4">
                
                {% with messages = get_flashed_messages() %}
                    {% if messages %}
                        {% for m in messages %}
                            <div class="alert alert-warning alert-dismissible fade show" role="alert">
                                <i class="bi bi-exclamation-triangle-fill me-2"></i>{{ m }}
                                <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
                            </div>
                        {% endfor %}
                    {% endif %}
                {% endwith %}

                <form method="post" action="{{ url_for('password_generator.generate') }}">
                    <div class="row g-4">
                        
                        <div class="col-md-6">
                            <label class="form-label fw-semibold">Longitud mínima</label>
                            <div class="input-group">
                                <span class="input-group-text bg-light"><i class="bi bi-sort-numeric-down"></i></span>
                                <input type="number" name="min_len" value="8" min="8" max="128" class="form-control" required>
                            </div>
                        </div>
                        <div class="col-md-6">
                            <label class="form-label fw-semibold">Longitud máxima</label>
                            <div class="input-group">
                                <span class="input-group-text bg-light"><i class="bi bi-sort-numeric-up-alt"></i></span>
                                <input type="number" name="max_len" value="16" min="8" max="128" class="form-control" required>
                            </div>
                        </div>

                        <div class="col-12">
                            <label class="form-label fw-semibold d-block mb-2">Caracteres (mínimo 3)</label>
                            <div class="d-flex flex-wrap gap-3 p-3 bg-light rounded border">
                                <div class="form-check">
                                    <input class="form-check-input" type="checkbox" id="mayus" name="types" value="mayusculas" checked>
                                    <label class="form-check-label" for="mayus">ABC (Mayús)</label>
                                </div>
                                <div class="form-check">
                                    <input class="form-check-input" type="checkbox" id="minus" name="types" value="minusculas" checked>
                                    <label class="form-check-label" for="minus">abc (Minús)</label>
                                </div>
                                <div class="form-check">
                                    <input class="form-check-input" type="checkbox" id="nums" name="types" value="numeros" checked>
                                    <label class="form-check-label" for="nums">123 (Números)</label>
                                </div>
                                <div class="form-check">
                                    <input class="form-check-input" type="checkbox" id="sym" name="types" value="simbolos">
                                    <label class="form-check-label" for="sym">@#$ (Símbolos)</label>
                                </div>
                            </div>
                        </div>

                        <div class="col-md-6">
                            <label class="form-label fw-semibold">Nivel de seguridad</label>
                            <select name="level" class="form-select">
                                <option value="bajo">Bajo</option>
                                <option value="medio" selected>Medio</option>
                                <option value="alto">Alto</option>
                            </select>
                        </div>

                        <div class="col-md-6 d-flex align-items-end">
                            <button class="btn btn-primary w-100 py-2 fw-bold shadow-sm">
                                <i class="bi bi-magic me-2"></i>Generar
                            </button>
                        </div>
                    </div>
                </form>
                <a href="{{ url_for('password_generator.vault') }}"
                class="btn btn-outline-dark mt-3 w-100">
                    <i class="bi bi-lock-fill"></i> Ver mis contraseñas
                </a>
                {% if password %}
                    <hr class="my-4">
                    <div class="bg-success-subtle p-4 rounded border border-success-subtle">
                        <h5 class="text-success fw-bold mb-3"><i class="bi bi-check-circle-fill me-2"></i>Contraseña lista</h5>
                        
                        <div class="input-group input-group-lg mb-2">
                            <input id="generated" type="text" class="form-control font-monospace text-center fw-bold text-dark" value="{{ password }}" readonly style="letter-spacing: 1px;">
                            <button class="btn btn-dark" onclick="copyText()" type="button" title="Copiar al portapapeles">
                                <i class="bi bi-clipboard"></i>
                            </button>
                            <a class="btn btn-success"
                                href="{{ url_for('password_generator.download', pw=password) }}"
                                role="button"
                                title="Descargar .txt">
                                    <i class="bi bi-download"></i>
                            </a>
                        </div>
                        
                        <div class="d-flex justify-content-between small text-muted mt-2">
                            <span><i class="bi bi-ruler me-1"></i>Longitud: {{ password|length }}</span>
                            <span><i class="bi bi-layers me-1"></i>Tipos: {{ used_types }}</span>
                        </div>
                    </div>
                    <form method="post" action="{{ url_for('password_generator.save_password') }}" class="mt-3">
                    <input type="hidden" name="password" value="{{ password }}">

                    <div class="input-group">
                        <input type="text"
                            name="title"
                            class="form-control"
                            placeholder="Título (Ej: Gmail, Banco, GitHub)"
                            required>
                        <button class="btn btn-primary">
                            <i class="bi bi-save"></i> Guardar
                        </button>
                    </div>
                </form>
                {% endif %}
                <a href="{{ url_for('password_generator.logout') }}"
                class="btn btn-outline-danger btn-sm position-absolute top-0 end-0 m-3">
                    <i class="bi bi-box-arrow-right"></i> Cerrar sesión
                </a>

                <div class="mt-4 pt-3 border-top">
                    <p class="small text-muted mb-0">
                        <i class="bi bi-info-circle me-1"></i>
                        <strong>Nota técnica:</strong> Se usa la librería <code>cryptography</code> de Python. El sistema evita automáticamente palabras de diccionario y repeticiones obvias.
                    </p>
                </div>
            </div>
        </div>

        <div class="text-center mt-4 text-muted small opacity-75">
            Hecho con seguridad en mente
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>

    <script>
        function copyText(){
            const el = document.getElementById('generated');
            if(!el) return;
            el.select();
            el.setSelectionRange(0, 99999); // Para móviles
            
            navigator.clipboard.writeText(el.value).then(() => {
                // Feedback visual simple sin alert molesto
                const btn = document.querySelector('button[onclick="copyText()"]');
                const originalHtml = btn.innerHTML;
                
                btn.classList.remove('btn-dark');
                btn.classList.add('btn-success');
                btn.innerHTML = '<i class="bi bi-check-lg"></i>';
                
                setTimeout(() => {
                    btn.innerHTML = originalHtml;
                    btn.classList.remove('btn-success');
                    btn.classList.add('btn-dark');
                }, 2000);
            }, () => {
                alert('No se pudo copiar automáticamente. Intenta seleccionarlo manualmente.');
            });
        }
    </script>
</body>
</html>
"""

# Helper validation functions

def validar_longitud(min_len, max_len):
    try:
        min_len = int(min_len)
        max_len = int(max_len)
    except Exception:
        raise ValueError('Longitudes inválidas')
    if min_len < 8:
        raise ValueError('La longitud mínima debe ser al menos 8 (RN1).')
    if max_len > 128:
        raise ValueError('La longitud máxima no puede exceder 128.')
    if min_len > max_len:
        raise ValueError('La longitud mínima no puede ser mayor que la máxima.')
    return min_len, max_len


def validar_tipos(tipos_list):
    tipos = [t for t in tipos_list if t in CHAR_SETS]
    if len(tipos) < 3:
        raise ValueError('Se deben seleccionar al menos 3 tipos de caracteres (RN2).')
    return tipos


def contiene_palabra_comun(pw_lower):
    # Chequea aparición de palabras comunes como substring
    for w in COMMON_WORDS:
        if w in pw_lower:
            return True
    return False


def tiene_repeticiones_consecutivas(pw):
    # Comprueba si hay dos caracteres iguales consecutivos
    return any(pw[i] == pw[i+1] for i in range(len(pw)-1))


@password_generator.route('/save', methods=['POST'])
@login_required
def save_password():
    title = request.form.get('title')
    password = request.form.get('password')

    if not title or not password:
        flash("Título y contraseña son obligatorios")
        return redirect(url_for('password_generator.index'))

    saved = SavedPassword(
        title=title,
        password=password,
        user_id=current_user.id
    )

    history = PasswordHistory(
        password=password,
        user_id=current_user.id
    )

    encrypted_pw = encrypt(password)

    db.session.add(SavedPassword(
        title=title,
        password=encrypted_pw,
        user_id=current_user.id
    ))

    db.session.add(PasswordHistory(
        password=encrypted_pw,
        user_id=current_user.id
    ))

    db.session.commit()

    flash("Contraseña guardada correctamente")
    return redirect(url_for('password_generator.index'))

@password_generator.route('/vault')
@login_required
def vault():
    passwords = SavedPassword.query.filter_by(user_id=current_user.id).all()
    history = PasswordHistory.query.filter_by(user_id=current_user.id)\
        .order_by(PasswordHistory.created_at.desc()).all()

    # DESCIFRAR
    for p in passwords:
        p.password = decrypt(p.password)

    for h in history:
        h.password = decrypt(h.password)

    return render_template('vault.html', passwords=passwords, history=history)

@password_generator.route('/delete/<int:id>')
@login_required
def delete_password(id):
    pw = SavedPassword.query.filter_by(id=id, user_id=current_user.id).first_or_404()
    db.session.delete(pw)
    db.session.commit()
    flash("Contraseña eliminada")
    return redirect(url_for('password_generator.vault'))

@password_generator.route('/clear-history')
@login_required
def clear_history():
    PasswordHistory.query.filter_by(user_id=current_user.id).delete()
    db.session.commit()
    flash("Historial eliminado")
    return redirect(url_for('password_generator.vault'))

# ====== GENERADOR ======
def generar_password(min_len, max_len, tipos, nivel):
    if nivel == 'bajo':
        length = min_len
    elif nivel == 'medio':
        length = (min_len + max_len) // 2
    elif nivel == 'alto':
        length = max_len
    else:
        raise ValueError('Nivel inválido')

    pool = ''.join(CHAR_SETS[t] for t in tipos)

    for _ in range(500):
        pw = [secrets.choice(CHAR_SETS[t]) for t in tipos]
        pw += [secrets.choice(pool) for _ in range(length - len(pw))]
        random.SystemRandom().shuffle(pw)
        pw = ''.join(pw)

        pw_lower = pw.lower()
        if any(w in pw_lower for w in COMMON_WORDS):
            continue
        if any(pw[i] == pw[i+1] for i in range(len(pw)-1)):
            continue

        return pw

    raise RuntimeError("No se pudo generar contraseña segura")

# ====== ROUTES ======
@password_generator.route('/', methods=['GET'])
@login_required
def index():
    return render_template_string(TEMPLATE, password=None, username=current_user.username)

@password_generator.route('/generate', methods=['POST'])
@login_required
def generate():
    try:
        min_len = int(request.form['min_len'])
        max_len = int(request.form['max_len'])
        tipos = request.form.getlist('types')
        nivel = request.form.get('level', 'medio')

        if len(tipos) < 3:
            raise ValueError('Selecciona al menos 3 tipos')

        pw = generar_password(min_len, max_len, tipos, nivel)

        return render_template_string(
            TEMPLATE,
            password=pw,
            used_types=', '.join(TIPOS_LABELS[t] for t in tipos),
            username=current_user.username
        )

    except Exception as e:
        flash(str(e))
        return redirect(url_for('password_generator.index'))

@password_generator.route('/download')
@login_required
def download():
    pw = request.args.get('pw', '')
    if not pw:
        flash('No hay contraseña para descargar')
        return redirect(url_for('password_generator.index'))

    buf = io.BytesIO()
    content = f"# Contraseña generada el {datetime.datetime.utcnow().isoformat()}Z\n{pw}\n"
    buf.write(content.encode('utf-8'))
    buf.seek(0)

    return send_file(
        buf,
        as_attachment=True,
        download_name='contraseña.txt',
        mimetype='text/plain'
    )

@password_generator.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Sesión cerrada correctamente')
    return redirect(url_for('auth.login'))  # ajusta si tu login tiene otro endpoint