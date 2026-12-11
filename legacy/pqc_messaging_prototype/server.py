from flask import Flask, request, jsonify

app = Flask(__name__)
users = {}
messages = []

@app.route("/register", methods=["POST"])
def register():
    data = request.json
    users[data["username"]] = {
        "kyber": data["kyber"],
        "dilithium": data["dilithium"]
    }
    return jsonify({"status": "registered"})

@app.route("/key/<username>")
def get_key(username):
    return jsonify(users.get(username, {}))

@app.route("/send", methods=["POST"])
def send():
    messages.append(request.json)
    return jsonify({"status": "sent"})

@app.route("/receive")
def receive():
    return jsonify(messages)

if __name__ == "__main__":
    app.run(port=5000)