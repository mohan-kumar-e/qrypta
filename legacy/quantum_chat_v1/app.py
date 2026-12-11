from flask import Flask, request, jsonify, send_from_directory
from flask_socketio import SocketIO, emit
from flask_cors import CORS
import datetime
import pqc
import encryption
import database

app = Flask(__name__)
CORS(app)

socketio = SocketIO(
    app,
    cors_allowed_origins="*",
    async_mode="threading"
)

database.init_db()

# --- STATIC FILE SERVING ---

@app.route('/')
def serve_index():
    return send_from_directory('static', 'index.html')

@app.route('/static/<path:path>')
def send_static(path):
    return send_from_directory('static', path)


# --- REST API: CRYPTOGRAPHY CO-PROCESSOR ---

@app.route('/api/crypto/encapsulate', methods=['POST'])
def api_encapsulate():
    """
    Simulates frontend performing Dual Kyber encapsulation for both receiver and sender.
    Takes target and sender usernames, fetches keys from DB, returns two ciphertexts and a shared secret.
    """
    data = request.json
    try:
        target_username = data['target_username']
        sender_username = data['sender_username']
        
        target_pub_hex = database.get_public_key(target_username)
        sender_pub_hex = database.get_public_key(sender_username)
        
        if not target_pub_hex or not sender_pub_hex:
            raise ValueError("Public key not found for one of the users.")

        target_pub = bytes.fromhex(target_pub_hex)
        sender_pub = bytes.fromhex(sender_pub_hex)

        c_target, c_sender, shared_secret = pqc.encapsulate_dual(target_pub, sender_pub)
        
        return jsonify({
            "status": "success",
            "ciphertext_target": c_target.hex(),
            "ciphertext_sender": c_sender.hex(),
            "shared_secret": shared_secret.hex()
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400

@app.route('/api/crypto/decapsulate', methods=['POST'])
def api_decapsulate():
    """
    Simulates frontend performing Kyber decapsulation.
    Takes ciphertext and the user's secret key (hex), returns shared secret.
    """
    data = request.json
    try:
        ciphertext = bytes.fromhex(data['ciphertext'])
        secret_key = bytes.fromhex(data['secret_key'])
        shared_secret = pqc.decapsulate(ciphertext, secret_key)
        return jsonify({
            "status": "success",
            "shared_secret": shared_secret.hex()
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400

@app.route('/api/crypto/encrypt', methods=['POST'])
def api_encrypt():
    """AES Encrypt message using the derived shared secret."""
    data = request.json
    try:
        shared_secret = bytes.fromhex(data['shared_secret'])
        message = data['message']
        encrypted_b64 = encryption.encrypt_message(shared_secret, message)
        return jsonify({"status": "success", "encrypted": encrypted_b64})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400

@app.route('/api/crypto/decrypt', methods=['POST'])
def api_decrypt():
    """AES Decrypt message using the derived shared secret."""
    data = request.json
    try:
        shared_secret = bytes.fromhex(data['shared_secret'])
        encrypted_b64 = data['encrypted_message']
        decrypted_text = encryption.decrypt_message(shared_secret, encrypted_b64)
        return jsonify({"status": "success", "decrypted": decrypted_text})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


# --- SOCKET IO HANDLERS ---

@socketio.on("register")
def handle_register(data):
    username = data["username"]
    password = data["password"]

    # 1. Generate Kyber Keypair
    public_key, secret_key = pqc.generate_keys()

    # 2. Register user with Public Key and Secret Key in database
    success = database.register_user(username, password, public_key.hex(), secret_key.hex())

    if success:
        # Return the secret key ONLY ONCE. The client must store it in localStorage.
        emit("register_response", {
            "status": "success",
            "secret_key": secret_key.hex()
        }, to=request.sid)
    else:
        emit("register_response", {"status": "failed"}, to=request.sid)

@socketio.on("login")
def handle_login(data):
    username = data["username"]
    user_data = database.login_user(username, data["password"])

    if user_data:
        # Mark user online
        database.update_last_seen(username, "Online")
        emit("login_response", {
            "status": "success", 
            "username": username,
            "secret_key": user_data.get("secret_key")
        }, to=request.sid)
        
        # Broadcast online status
        socketio.emit("status_update", {"username": username, "status": "Online"})
        
        contacts = database.get_contacts(username)
        emit("contacts", contacts, to=request.sid)
    else:
        emit("login_response", {"status": "failed"}, to=request.sid)

@socketio.on("logout")
def handle_logout(data):
    username = data["username"]
    time_str = datetime.datetime.now().strftime("%H:%M")
    database.update_last_seen(username, time_str)
    socketio.emit("status_update", {"username": username, "status": f"Last seen at {time_str}"})

@socketio.on("disconnect")
def handle_disconnect():
    # In a real app we'd map session ID to username.
    # For prototype, clients must send logout explicitly if they disconnect gracefully.
    pass

@socketio.on("request_public_key")
def handle_request_public_key(data):
    target = data["target_username"]
    pub_key_hex = database.get_public_key(target)
    emit("public_key_response", {"target": target, "public_key": pub_key_hex}, to=request.sid)

@socketio.on("request_contacts")
def handle_request_contacts(data):
    # Dynamically refetch contacts whenever someone drops or joins
    username = data.get("username")
    if username:
        contacts = database.get_contacts(username)
        emit("contacts", contacts, to=request.sid)

@socketio.on("message")
def handle_message(data):
    sender = data["sender"]
    receiver = data["receiver"]
    
    # Pack the PQC ciphertext and AES encrypted message together
    packed_message = f"{data['ciphertext']}|{data['payload']}"
    
    time_str = datetime.datetime.now().strftime("%H:%M")
    database.save_message(sender, receiver, packed_message, time_str)

    # Relay to everyone. The frontend will filter and decrypt if it's meant for them.
    socketio.emit("message", {
        "sender": sender,
        "receiver": receiver,
        "packed_message": packed_message,
        "time": time_str,
        "is_read": False
    })

@socketio.on("mark_read")
def handle_mark_read(data):
    sender = data["sender"]
    receiver = data["receiver"]
    
    # Mark messages from sender as read by the receiver
    database.mark_messages_read(sender, receiver)
    
    # Broadcast read receipt back to the original sender
    socketio.emit("read_receipt", {"viewer": receiver, "target": sender})

@socketio.on("load_chat")
def handle_load_chat(data):
    # data can either use sender/receiver or currentUser/selectedUser syntax based on previous buggy history
    currentUser = data.get("currentUser", data.get("receiver"))
    selectedUser = data.get("selectedUser", data.get("sender"))
    
    # We are opening the chat, so mark incoming messages from selectedUser as read
    database.mark_messages_read(selectedUser, currentUser)
    socketio.emit("read_receipt", {"viewer": currentUser, "target": selectedUser})
    
    history = database.get_private_messages(currentUser, selectedUser)
    
    # Emit JSON friendly structure
    emit("chat_history", history, to=request.sid)

if __name__ == "__main__":
    socketio.run(app, host="127.0.0.1", port=5000, debug=True, allow_unsafe_werkzeug=True)