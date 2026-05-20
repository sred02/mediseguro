from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from datetime import datetime, timedelta
import hashlib, json, os, secrets, re

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# ─── Archivos de persistencia ──────────────────────────────────────────────────
DATA_DIR   = os.path.join(os.path.dirname(__file__), "data")
EVENTS_F   = os.path.join(DATA_DIR, "events.json")
MESSAGES_F = os.path.join(DATA_DIR, "messages.json")
FAILED_F   = os.path.join(DATA_DIR, "failed_attempts.json")

os.makedirs(DATA_DIR, exist_ok=True)

def _load(path, default):
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return default

def _save(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

def load_events():   return _load(EVENTS_F,   [])
def load_messages(): return _load(MESSAGES_F, [])
def load_failed():   return _load(FAILED_F,   {})

def save_events(d):   _save(EVENTS_F,   d)
def save_messages(d): _save(MESSAGES_F, d)
def save_failed(d):   _save(FAILED_F,   d)

# ─── Usuarios del sistema ──────────────────────────────────────────────────────
def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()

USERS = {
    "admin":     {"password": sha256("Admin2026!"), "role": "admin",   "name": "Administrador TI",    "hours": [8, 20]},
    "dr.garcia": {"password": sha256("Med@2026"),   "role": "medico",  "name": "Dr. García",          "hours": [7, 19]},
    "dr.lopez":  {"password": sha256("Lopez#123"),  "role": "medico",  "name": "Dra. López",          "hours": [7, 19]},
}

MAX_FAILED = 3  # bloqueo tras 3 intentos fallidos

# ─── Helpers de log ────────────────────────────────────────────────────────────
def log_event(tipo, mensaje, usuario="sistema", ip=""):
    events = load_events()
    events.append({
        "id":       len(events) + 1,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "tipo":     tipo,          # login_ok | login_fail | logout | message | integrity | suspicious | sgsi
        "mensaje":  mensaje,
        "usuario":  usuario,
        "ip":       ip,
    })
    save_events(events)

def is_suspicious(username, ip):
    failed = load_failed()
    key = f"{username}:{ip}"
    return failed.get(key, 0) >= MAX_FAILED

def register_failed(username, ip):
    failed = load_failed()
    key = f"{username}:{ip}"
    failed[key] = failed.get(key, 0) + 1
    save_failed(failed)
    return failed[key]

def clear_failed(username, ip):
    failed = load_failed()
    key = f"{username}:{ip}"
    failed.pop(key, None)
    save_failed(failed)

# ─── Caesar cipher (educativo) + XOR simple ───────────────────────────────────
def caesar_encrypt(text, shift=7):
    result = []
    for c in text:
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            result.append(chr((ord(c) - base + shift) % 26 + base))
        else:
            result.append(c)
    return ''.join(result)

def caesar_decrypt(text, shift=7):
    return caesar_encrypt(text, -shift)

def simple_encrypt(text, key="MediSeguro2026"):
    """XOR con clave repetida + base64-like hex encoding — simulación educativa"""
    key_bytes = key.encode()
    encrypted = bytes([ord(c) ^ key_bytes[i % len(key_bytes)] for i, c in enumerate(text)])
    return encrypted.hex()

def simple_decrypt(hex_text, key="MediSeguro2026"):
    key_bytes = key.encode()
    encrypted = bytes.fromhex(hex_text)
    return ''.join([chr(b ^ key_bytes[i % len(key_bytes)]) for i, b in enumerate(encrypted)])

# ─── Rutas ─────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    if "user" in session:
        role = session.get("role")
        if role == "admin":   return redirect(url_for("admin"))
        if role == "medico":  return redirect(url_for("medico"))
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    data     = request.get_json()
    username = data.get("username", "").strip()
    password = data.get("password", "")
    hour     = datetime.now().hour
    ip       = request.remote_addr

    # Usuario no existe
    if username not in USERS:
        log_event("login_fail", f"Usuario desconocido: '{username}'", username, ip)
        register_failed(username, ip)
        return jsonify({"ok": False, "msg": "Credenciales incorrectas."})

    user = USERS[username]

    # Bloqueado por intentos fallidos
    if is_suspicious(username, ip):
        log_event("suspicious", f"ALERTA: cuenta bloqueada '{username}' — demasiados intentos fallidos desde {ip}", username, ip)
        return jsonify({"ok": False, "msg": "⚠ Cuenta temporalmente bloqueada. Contacta al administrador."})

    # Contraseña incorrecta
    if user["password"] != sha256(password):
        count = register_failed(username, ip)
        log_event("login_fail", f"Contraseña incorrecta para '{username}' ({count}/{MAX_FAILED} intentos)", username, ip)
        if count >= MAX_FAILED:
            log_event("suspicious", f"ALERTA: cuenta bloqueada '{username}' tras {MAX_FAILED} intentos fallidos", username, ip)
        return jsonify({"ok": False, "msg": f"Credenciales incorrectas. ({count}/{MAX_FAILED} intentos)"})

    # Fuera de horario
    h_start, h_end = user["hours"]
    if not (h_start <= hour < h_end):
        log_event("suspicious", f"ALERTA: acceso fuera de horario — '{username}' a las {hour:02d}:00 (permitido {h_start}:00–{h_end}:00)", username, ip)
        return jsonify({"ok": False, "msg": f"⚠ Acceso denegado: fuera del horario permitido ({h_start}:00 – {h_end}:00)."})

    # Login exitoso
    clear_failed(username, ip)
    session["user"]  = username
    session["role"]  = user["role"]
    session["name"]  = user["name"]
    log_event("login_ok", f"Sesión iniciada correctamente — rol: {user['role']}", username, ip)
    return jsonify({"ok": True, "role": user["role"]})

@app.route("/logout")
def logout():
    user = session.get("user", "?")
    log_event("logout", "Sesión cerrada", user)
    session.clear()
    return redirect(url_for("login"))

# ─── ADMIN ─────────────────────────────────────────────────────────────────────
@app.route("/admin")
def admin():
    if session.get("role") != "admin":
        return redirect(url_for("login"))
    return render_template("admin.html", name=session["name"])

@app.route("/api/events")
def api_events():
    if session.get("role") != "admin":
        return jsonify([])
    events = load_events()
    return jsonify(list(reversed(events)))

@app.route("/api/stats")
def api_stats():
    if session.get("role") != "admin":
        return jsonify({})
    events = load_events()
    stats = {
        "total":       len(events),
        "logins_ok":   sum(1 for e in events if e["tipo"] == "login_ok"),
        "logins_fail": sum(1 for e in events if e["tipo"] == "login_fail"),
        "suspicious":  sum(1 for e in events if e["tipo"] == "suspicious"),
        "messages":    sum(1 for e in events if e["tipo"] == "message"),
    }
    return jsonify(stats)

@app.route("/api/users_status")
def api_users_status():
    if session.get("role") != "admin":
        return jsonify([])
    failed = load_failed()
    result = []
    for uname, udata in USERS.items():
        blocked = any(v >= MAX_FAILED for k, v in failed.items() if k.startswith(uname + ":"))
        result.append({
            "username": uname,
            "name":     udata["name"],
            "role":     udata["role"],
            "hours":    f"{udata['hours'][0]}:00 – {udata['hours'][1]}:00",
            "blocked":  blocked,
        })
    return jsonify(result)

@app.route("/api/unblock", methods=["POST"])
def api_unblock():
    if session.get("role") != "admin":
        return jsonify({"ok": False})
    data     = request.get_json()
    username = data.get("username")
    failed   = load_failed()
    keys_to_del = [k for k in failed if k.startswith(username + ":")]
    for k in keys_to_del:
        del failed[k]
    save_failed(failed)
    log_event("sgsi", f"Admin desbloqueó la cuenta de '{username}'", session["user"])
    return jsonify({"ok": True})

# ─── MÉDICO ────────────────────────────────────────────────────────────────────
@app.route("/medico")
def medico():
    if session.get("role") != "medico":
        return redirect(url_for("login"))
    return render_template("medico.html", name=session["name"], user=session["user"])

@app.route("/api/send_message", methods=["POST"])
def api_send_message():
    if session.get("role") != "medico":
        return jsonify({"ok": False, "msg": "No autorizado"})

    data      = request.get_json()
    plain     = data.get("message", "").strip()
    recipient = data.get("recipient", "")

    if not plain:
        return jsonify({"ok": False, "msg": "El mensaje no puede estar vacío."})

    # Cifrar
    encrypted = simple_encrypt(plain)
    # Hash de integridad
    msg_hash  = sha256(plain)

    msg = {
        "id":        len(load_messages()) + 1,
        "from":      session["user"],
        "from_name": session["name"],
        "to":        recipient,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "encrypted": encrypted,
        "hash":      msg_hash,
        "tampered":  False,
    }
    messages = load_messages()
    messages.append(msg)
    save_messages(messages)

    log_event("message", f"Mensaje cifrado enviado a '{recipient}' — hash: {msg_hash[:16]}...", session["user"])
    return jsonify({
        "ok":       True,
        "id":       msg["id"],
        "encrypted": encrypted,
        "hash":     msg_hash,
    })

@app.route("/api/my_messages")
def api_my_messages():
    if session.get("role") != "medico":
        return jsonify([])
    user     = session["user"]
    messages = load_messages()
    # Mensajes enviados O recibidos por este usuario
    mine = [m for m in messages if m["from"] == user or m["to"] == user]
    # Añadir texto descifrado para visualización
    for m in mine:
        try:
            m["decrypted"] = simple_decrypt(m["encrypted"])
        except Exception:
            m["decrypted"] = "[Error al descifrar]"
    return jsonify(list(reversed(mine)))

@app.route("/api/verify_integrity", methods=["POST"])
def api_verify_integrity():
    if session.get("role") != "medico":
        return jsonify({"ok": False})
    data   = request.get_json()
    msg_id = data.get("id")
    messages = load_messages()
    msg = next((m for m in messages if m["id"] == msg_id), None)
    if not msg:
        return jsonify({"ok": False, "msg": "Mensaje no encontrado"})
    try:
        decrypted = simple_decrypt(msg["encrypted"])
        recalculated = sha256(decrypted)
        intact = (recalculated == msg["hash"])
        log_event("integrity", f"Verificación de integridad msg #{msg_id}: {'OK' if intact else 'FALLO — ALTERADO'}", session["user"])
        return jsonify({"ok": True, "intact": intact, "original_hash": msg["hash"], "current_hash": recalculated})
    except Exception as e:
        return jsonify({"ok": False, "msg": str(e)})

@app.route("/api/medicos_list")
def api_medicos_list():
    if session.get("role") != "medico":
        return jsonify([])
    me = session["user"]
    return jsonify([
        {"username": u, "name": d["name"]}
        for u, d in USERS.items()
        if d["role"] == "medico" and u != me
    ])

if __name__ == "__main__":
    log_event("sgsi", "Sistema MediSeguro iniciado")
    app.run(debug=True, port=5000)
