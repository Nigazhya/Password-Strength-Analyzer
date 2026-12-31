import re
import secrets
import string
import hashlib
import json
import os

FILE = "password_history.json"


def check_password(password):
    score = 0

    if len(password) >= 8:
        score += 1
    if re.search(r"[A-Z]", password):
        score += 1
    if re.search(r"[a-z]", password):
        score += 1
    if re.search(r"[0-9]", password):
        score += 1
    if re.search(r"[^A-Za-z0-9]", password):
        score += 1

    if score <= 2:
        strength = "Weak"
    elif score <= 4:
        strength = "Medium"
    else:
        strength = "Strong"

    return score, strength


def generate_password():
    characters = string.ascii_letters + string.digits + "!@#$%"
    return "".join(secrets.choice(characters) for _ in range(12))


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 200_000
    ).hex()


def load_history():
    if not os.path.exists(FILE):
        return []

    try:
        with open(FILE, "r", encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError):
        return []


def check_history(password):
    for item in load_history():
        salt = bytes.fromhex(item["salt"])
        if hash_password(password, salt) == item["hash"]:
            return True
    return False


def save_password(password):
    history = load_history()
    salt = secrets.token_bytes(16)

    history.append({
        "salt": salt.hex(),
        "hash": hash_password(password, salt)
    })

    with open(FILE, "w", encoding="utf-8") as file:
        json.dump(history, file, indent=4)


def main():
    print("===== PASSWORD STRENGTH ANALYZER =====")
    password = input("Enter your password: ")

    score, strength = check_password(password)

    print("\nPassword Strength:", strength)
    print("Score:", score, "/ 5")

    previously_used = check_history(password)

    if previously_used:
        print("Warning: This password was used before!")
    else:
        print("Password is not found in saved history.")

    if strength in ("Weak", "Medium"):
        print("\nSuggested Strong Password:")
        print(generate_password())

    elif not previously_used:
        save_password(password)
        print("\nPassword hash saved successfully.")
    else:
        print("\nPassword was not saved again.")

    print("\n===== ANALYSIS COMPLETED =====")


if __name__ == "__main__":
    main()
