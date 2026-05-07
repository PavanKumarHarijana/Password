from __future__ import annotations

import hashlib
import random
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, render_template, request

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "database.db"

app = Flask(__name__)


def get_db_connection() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database() -> None:
    with get_db_connection() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS password_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action_type TEXT NOT NULL,
                password_hash TEXT,
                password_length INTEGER NOT NULL,
                score INTEGER,
                label TEXT,
                metadata TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        connection.commit()


def current_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def build_character_pool(include_uppercase: bool, include_lowercase: bool, include_numbers: bool, include_special: bool) -> dict[str, str]:
    pools = {
        "uppercase": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "lowercase": "abcdefghijklmnopqrstuvwxyz",
        "numbers": "0123456789",
        "special": "!@#$%^&*()-_=+[]{}|;:,.<>?/"
    }
    selected = {}
    if include_uppercase:
        selected["uppercase"] = pools["uppercase"]
    if include_lowercase:
        selected["lowercase"] = pools["lowercase"]
    if include_numbers:
        selected["numbers"] = pools["numbers"]
    if include_special:
        selected["special"] = pools["special"]
    return selected


def generate_password(length: int, include_uppercase: bool, include_lowercase: bool, include_numbers: bool, include_special: bool) -> str:
    pools = build_character_pool(include_uppercase, include_lowercase, include_numbers, include_special)
    if not pools:
        raise ValueError("Select at least one character type.")

    if length < len(pools):
        raise ValueError(f"Length must be at least {len(pools)} when all selected character sets must be represented.")

    password_chars = [secrets.choice(pool) for pool in pools.values()]
    combined_pool = "".join(pools.values())
    password_chars.extend(secrets.choice(combined_pool) for _ in range(length - len(password_chars)))

    random.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)


def check_password_strength(password: str) -> dict[str, object]:
    length = len(password)
    has_uppercase = bool(re.search(r"[A-Z]", password))
    has_lowercase = bool(re.search(r"[a-z]", password))
    has_digits = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^A-Za-z0-9]", password))

    score = 0
    suggestions: list[str] = []

    if length >= 8:
        score += 20
    else:
        suggestions.append("Use at least 8 characters.")

    if length >= 12:
        score += 15
    else:
        suggestions.append("Increase the password length to 12 or more characters.")

    if length >= 16:
        score += 10

    if has_uppercase:
        score += 15
    else:
        suggestions.append("Add uppercase letters.")

    if has_lowercase:
        score += 15
    else:
        suggestions.append("Add lowercase letters.")

    if has_digits:
        score += 10
    else:
        suggestions.append("Add at least one number.")

    if has_special:
        score += 10
    else:
        suggestions.append("Add at least one special character.")

    if length >= 20:
        score += 10

    score = min(score, 100)

    if score < 40:
        label = "Weak"
    elif score < 75:
        label = "Medium"
    else:
        label = "Strong"

    if length < 8:
        suggestions.append("Short passwords are easier to crack.")

    if not suggestions:
        suggestions.append("This is a strong password pattern.")

    return {
        "score": score,
        "label": label,
        "length": length,
        "has_uppercase": has_uppercase,
        "has_lowercase": has_lowercase,
        "has_digits": has_digits,
        "has_special": has_special,
        "suggestions": suggestions,
    }


def save_history(action_type: str, password: str, password_length: int, score: int | None, label: str | None, metadata: dict[str, object]) -> None:
    with get_db_connection() as connection:
        connection.execute(
            """
            INSERT INTO password_history (
                action_type,
                password_hash,
                password_length,
                score,
                label,
                metadata,
                created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                action_type,
                hash_password(password),
                password_length,
                score,
                label,
                str(metadata),
                current_timestamp(),
            ),
        )
        connection.commit()


def serialize_history_row(row: sqlite3.Row) -> dict[str, object]:
    return {
        "id": row["id"],
        "action_type": row["action_type"],
        "password_length": row["password_length"],
        "score": row["score"],
        "label": row["label"],
        "metadata": row["metadata"],
        "created_at": row["created_at"],
    }


@app.route("/")
def index() -> str:
    return render_template("index.html")


@app.route("/generate-password", methods=["POST"])
def generate_password_route():
    data = request.get_json(silent=True) or {}

    try:
        length = int(data.get("length", 12))
        include_uppercase = bool(data.get("include_uppercase", True))
        include_lowercase = bool(data.get("include_lowercase", True))
        include_numbers = bool(data.get("include_numbers", True))
        include_special = bool(data.get("include_special", True))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid input values."}), 400

    if not 8 <= length <= 32:
        return jsonify({"error": "Length must be between 8 and 32."}), 400

    try:
        password = generate_password(length, include_uppercase, include_lowercase, include_numbers, include_special)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    payload = {
        "password": password,
        "length": length,
        "include_uppercase": include_uppercase,
        "include_lowercase": include_lowercase,
        "include_numbers": include_numbers,
        "include_special": include_special,
    }
    save_history("generated", password, length, None, None, payload)

    return jsonify({"password": password, "message": "Password generated successfully."})


@app.route("/check-password", methods=["POST"])
def check_password_route():
    data = request.get_json(silent=True) or {}
    password = str(data.get("password", ""))

    if not password:
        return jsonify({"error": "Password is required."}), 400

    result = check_password_strength(password)
    save_history(
        "checked",
        password,
        len(password),
        int(result["score"]),
        str(result["label"]),
        result,
    )

    return jsonify(result)


@app.route("/history", methods=["GET"])
def history_route():
    limit = request.args.get("limit", default=10, type=int)
    limit = max(1, min(limit, 50))

    with get_db_connection() as connection:
        rows = connection.execute(
            """
            SELECT id, action_type, password_length, score, label, metadata, created_at
            FROM password_history
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return jsonify({"history": [serialize_history_row(row) for row in rows]})


initialize_database()


if __name__ == "__main__":
    app.run(debug=True)
