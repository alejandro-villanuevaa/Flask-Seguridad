# app.py  —  Flask + clases del taller
from flask import Flask, request, jsonify, send_from_directory
from crypto_utils import TOTPUtils, HashUtils, HMACUtils
from user_repository import UserRepository
from auth_service import AuthService, AuthResult
from two_factor_service import TwoFactorService, TwoFactorResult
from session_manager import SessionManager
from message_sender import MessageSender
from message_receiver import MessageReceiver
import os

app = Flask(__name__, static_folder="static", static_url_path="")

# ── Constante compartida ──────────────────────────────────────────
SHARED_SECRET = "super_clave_compartida_entre_sistemas_2024"

# ── Instancias (una por proceso, en memoria) ──────────────────────
user_repo    = UserRepository()
auth_svc     = AuthService(user_repo)
twofa_svc    = TwoFactorService()
session_mgr  = SessionManager()
msg_sender   = MessageSender(SHARED_SECRET)
msg_receiver = MessageReceiver(SHARED_SECRET)

# ── Usuarios por defecto ──────────────────────────────────────────
def load_defaults():
    defaults = [("admin", "Admin123!"), ("usuario1", "Pass456#")]
    for u, p in defaults:
        try:
            secret = TOTPUtils.generate_secret()
            user_repo.register(u, p, secret)
            print(f"[boot] {u} | secret: {secret}")
        except ValueError:
            pass

load_defaults()

# ═══════════════════════════════════════════════════════════════════
#  RUTAS — USUARIOS
# ═══════════════════════════════════════════════════════════════════
@app.route("/api/users", methods=["GET"])
def get_users():
    return jsonify(user_repo.list_all())

@app.route("/api/users/register", methods=["POST"])
def register():
    data = request.json
    username = data.get("username", "").strip()
    password = data.get("password", "")
    if not username or not password:
        return jsonify({"success": False, "message": "Completa todos los campos."}), 400
    try:
        secret = TOTPUtils.generate_secret()
        user_repo.register(username, password, secret)
        return jsonify({"success": True, "totp_secret": secret,
                        "message": f"Usuario '{username}' registrado."})
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 409

# ═══════════════════════════════════════════════════════════════════
#  RUTAS — AUTENTICACIÓN
# ═══════════════════════════════════════════════════════════════════
@app.route("/api/auth/step1", methods=["POST"])
def login_step1():
    data = request.json
    result, user = auth_svc.authenticate(data.get("username",""), data.get("password",""))
    if result == AuthResult.SUCCESS:
        demo_otp = twofa_svc.current_otp(user)
        return jsonify({"success": True, "demo_otp": demo_otp,
                        "message": "Credenciales válidas. Se requiere 2FA."})
    msg = "Usuario no encontrado." if result == AuthResult.USER_NOT_FOUND else "Contraseña incorrecta."
    return jsonify({"success": False, "message": msg}), 401

@app.route("/api/auth/step2", methods=["POST"])
def login_step2():
    data = request.json
    user = user_repo.find(data.get("username",""))
    if not user:
        return jsonify({"success": False, "message": "Usuario no encontrado."}), 404
    result = twofa_svc.verify(user, data.get("otp",""))
    if result == TwoFactorResult.SUCCESS:
        session = session_mgr.create(user.username)
        return jsonify({"success": True, "session_id": session.session_id,
                        "message": f"Bienvenido, {user.username}."})
    return jsonify({"success": False, "message": "Código 2FA incorrecto."}), 401

@app.route("/api/auth/logout", methods=["POST"])
def logout():
    sid = request.json.get("session_id","")
    session_mgr.invalidate(sid)
    return jsonify({"success": True})

@app.route("/api/auth/otp", methods=["POST"])
def get_otp():
    """Retorna el OTP actual (para el contador del frontend)."""
    user = user_repo.find(request.json.get("username",""))
    if not user:
        return jsonify({"otp": "------"})
    return jsonify({"otp": twofa_svc.current_otp(user),
                    "seconds_left": 30 - (__import__("time").time() % 30)})

# ═══════════════════════════════════════════════════════════════════
#  RUTAS — MENSAJES
# ═══════════════════════════════════════════════════════════════════
@app.route("/api/messages/send", methods=["POST"])
def send_message():
    data = request.json
    session = session_mgr.get(data.get("session_id",""))
    if not session:
        return jsonify({"success": False, "message": "Sesión inválida o expirada."}), 401
    payload = msg_sender.send(data.get("content",""), session.username)
    # Pasar por el sistema secundario
    if data.get("tamper"):
        payload["content"] += " [ALTERADO POR ATACANTE]"
    reception = msg_receiver.receive(payload)
    return jsonify({"success": True, "payload": payload, "reception": reception})

@app.route("/api/messages/log", methods=["GET"])
def get_log():
    return jsonify(msg_receiver.log)

# ═══════════════════════════════════════════════════════════════════
#  RUTAS — CRYPTO (demo en vivo)
# ═══════════════════════════════════════════════════════════════════
@app.route("/api/crypto/hash", methods=["POST"])
def get_hash():
    msg = request.json.get("message","")
    return jsonify({"hash": HashUtils.generate(msg) if msg else ""})

@app.route("/api/crypto/hmac", methods=["POST"])
def get_hmac():
    msg = request.json.get("message","")
    key = request.json.get("key","")
    return jsonify({"hmac": HMACUtils.generate(msg, key) if msg and key else ""})

@app.route("/api/crypto/verify-hash", methods=["POST"])
def verify_hash():
    msg      = request.json.get("message","")
    expected = request.json.get("hash","")
    ok = HashUtils.verify(msg, expected) if msg and expected else False
    return jsonify({"valid": ok})

# ═══════════════════════════════════════════════════════════════════
#  FRONTEND
# ═══════════════════════════════════════════════════════════════════
@app.route("/")
def index():
    return send_from_directory("static", "index.html")

if __name__ == "__main__":
    app.run(debug=True, port=5000)
