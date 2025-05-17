import os
import subprocess
import sqlite3
from flask import Flask, request

app = Flask(__name__)

# 1. Hardcoded secret key (Sensitive info)
SECRET_KEY = "12345-SECRET-HARDCODED"

# 2. Command Injection
@app.route("/ping", methods=["GET"])
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)
    return f"Pinging {host}..."

# 3. SQL Injection
@app.route("/user", methods=["POST"])
def get_user():
    username = request.form.get("username")
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    result = cursor.fetchall()
    conn.close()
    return str(result)

# 4. Insecure subprocess usage
@app.route("/run", methods=["POST"])
def run_command():
    command = request.form.get("cmd")
    output = subprocess.check_output(command, shell=True)
    return output

# 5. Debug mode enabled (info disclosure)
if __name__ == "__main__":
    app.run(debug=True)
