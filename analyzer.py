import base64
import getpass
import hashlib
import secrets
import sqlite3
import string
import urllib.request

import bcrypt
from zxcvbn import zxcvbn

DB_FILE = "password_history.db"
MIN_LENGTH = 15


def complexity_tips(password):
    tips = []
    if len(password) < MIN_LENGTH:
        tips.append(f"Make it at least {MIN_LENGTH} characters long")
    if not any(c.islower() for c in password):
        tips.append("Add a lowercase letter")
    if not any(c.isupper() for c in password):
        tips.append("Add an uppercase letter")
    if not any(c.isdigit() for c in password):
        tips.append("Add a number")
    if not any(not c.isalnum() for c in password):
        tips.append("Add a symbol")
    return tips


def breach_count(password):
    digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    request = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"User-Agent": "password-strength-analyzer"},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # nosec B310  
            lines = response.read().decode().splitlines()
    except OSError:
        return None
    for line in lines:
        found, count = line.split(":")
        if found == suffix:
            return int(count)
    return 0


def suggest_password(length=18):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if not complexity_tips(candidate):
            return candidate


def prepare(password):
    return base64.b64encode(hashlib.sha256(password.encode()).digest())


def open_history():
    connection = sqlite3.connect(DB_FILE)
    connection.execute("CREATE TABLE IF NOT EXISTS history (hash BLOB NOT NULL)")
    return connection


def was_used_before(connection, password):
    rows = connection.execute("SELECT hash FROM history")
    return any(bcrypt.checkpw(prepare(password), row[0]) for row in rows)


def remember(connection, password):
    hashed = bcrypt.hashpw(prepare(password), bcrypt.gensalt())
    connection.execute("INSERT INTO history (hash) VALUES (?)", (hashed,))
    connection.commit()


def main():
    print("Password Strength Analyzer")
    password = getpass.getpass("Test password (typing stays hidden): ")
    if not password:
        print("You did not type anything.")
        return

    tips = complexity_tips(password)
    score = zxcvbn(password[:72])["score"]  # 0 (worst) to 4 (best)
    breaches = breach_count(password)

    if len(password) < MIN_LENGTH:
        score = min(score, 2)
    if breaches:
        score = 0

    labels = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]
    print(f"\nLength: {len(password)}")
    print(f"Strength: {labels[score]} ({score}/4)")

    if breaches is None:
        print("Breach check: could not connect, so not checked")
    elif breaches:
        print(f"Breach check: found {breaches} times. Do not use it!")
    else:
        print("Breach check: not found in known breaches")

    for tip in tips:
        print(f"- {tip}")

    connection = open_history()
    reused = was_used_before(connection, password)
    if reused:
        print("You have used this password before. Choose a new one.")
    elif score >= 3:
        if input("Save to history to block reuse? (y/n): ").lower() == "y":
            remember(connection, password)
            print("Saved as a hash.")
    connection.close()

    if score < 3 or reused:
        print(f"\nSuggested password: {suggest_password()}")


if __name__ == "__main__":
    main()