from flask import Flask, request, jsonify
import bcrypt
import secrets
import time

app = Flask(__name__)

# In-memory storage
otp_store = {}

# Config
OTP_EXPIRY = 600          # 10 minutes (in seconds)
MAX_ATTEMPTS = 5
MAX_SEND = 3
WINDOW = 600              # 10 minutes


# Generate secure OTP (CSPRNG)

def generate_otp():
    return str(secrets.randbelow(900000) + 100000)  # 6-digit OTP

# Generate session token
def generate_token():
    return secrets.token_hex(16)


# SEND OTP

@app.route('/auth/send', methods=['POST'])
def send_otp():
    data = request.json
    identifier = data.get("identifier")

    if not identifier:
        return jsonify({"message": "Identifier required"}), 400

    now = int(time.time())
    entry = otp_store.get(identifier, {})

    # Rate limiting
    if entry:
        first_request = entry.get("first_request_time", now)
        send_count = entry.get("send_count", 0)

        if now - first_request < WINDOW:
            if send_count >= MAX_SEND:
                return jsonify({"message": "Rate limit exceeded"}), 429
        else:
            # Reset window
            send_count = 0
            first_request = now
    else:
        send_count = 0
        first_request = now

    otp = generate_otp()
    hashed = bcrypt.hashpw(otp.encode(), bcrypt.gensalt())

    # Store data
    otp_store[identifier] = {
        "hash": hashed,
        "expires_at": now + OTP_EXPIRY,
        "attempts": 0,
        "used": False,
        "send_count": send_count + 1,
        "first_request_time": first_request
    }

    # Log OTP (for development only)
    print(f"OTP for {identifier}: {otp}")

    return jsonify({
        "message": f"OTP sent to {identifier}"
    }), 200


# VERIFY OTP

@app.route('/auth/verify', methods=['POST'])
def verify_otp():
    data = request.json
    identifier = data.get("identifier")
    code = data.get("code")

    entry = otp_store.get(identifier)

    if not entry:
        return jsonify({"message": "Invalid or expired code"}), 400

    now = int(time.time())

    if now > entry["expires_at"]:
        return jsonify({"message": "Code expired"}), 400

    if entry["used"]:
        return jsonify({"message": "Code already used"}), 400

    if entry["attempts"] >= MAX_ATTEMPTS:
        return jsonify({"message": "Too many attempts"}), 429

    # Verify hash
    if not bcrypt.checkpw(code.encode(), entry["hash"]):
        entry["attempts"] += 1
        return jsonify({
            "message": "Invalid code",
            "attempts_remaining": MAX_ATTEMPTS - entry["attempts"]
        }), 400

    # Success
    entry["used"] = True

    return jsonify({
        "message": "Verified",
        "session_token": generate_token()
    }), 200


if __name__ == '__main__':
    app.run(debug=True)