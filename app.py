"""
Password Strength Checker - Python Flask Backend
Cyber Security Student Project | Alizah Zahid
Enhanced version with additional security analysis features

Run on your laptop (localhost):
    pip install -r requirements.txt
    python app.py
Then open: http://127.0.0.1:5000
"""
import math
import re
import secrets
import string
import json
from datetime import datetime

from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# Common passwords from multiple sources for robust detection
COMMON_PASSWORDS = {
    # Top 10 most common
    "password", "123456", "123456789", "qwerty", "letmein", "admin",
    "welcome", "monkey", "dragon", "football",
    # Variants and extended
    "welcome1", "password1", "admin123", "test123", "guest",
    # Extended common lists
    "sunshine", "princess", "football", "shadow", "master",
    "sunrise", "superman", "trustno1", "starwars", "whatever",
    "baseball", "killer", "hunter", "charlie", "donald",
    "login", "passw0rd", "p@ssw0rd", "aa123456", "cricket",
    "hello", "pakistan", "allah", "786786", "112233",
    "121212", "654321", "987654321", "000000", "1234",
    "abcd1234", "secret", "computer", "internet",
    # German common passwords (relevant for Germany internship)
    "testpass", "test123", "admin1234", "pass1234",
}

# Keyboard sequences (QWERTY patterns)
SEQUENCES = ["qwer", "wert", "erty", "asdf", "zxcv", "qaws", "zaq", "1234", "5678", "8765", "4321"]

# German-specific common patterns and words
GERMAN_COMMON = [
    "testpass", "admin123", "pass1234", "qwertz", "wertz", "abc123",
    "12345", "1234567", "hallo", "passwort", "deutsch", "test1234",
]


def _is_german_common(password_lower: str) -> bool:
    """Check if password contains German-common words/patterns."""
    for word in GERMAN_COMMON:
        if word in password_lower:
            return True
    # Check for common German words
    german_words = ["hallo", "test", "passwort", "deutsch", "wort", "pass", "12345", "123456"]
    for word in german_words:
        if word in password_lower:
            return True
    return False


def check_strength(password: str) -> dict:
    """Estimate guessing resistance from the character set and patterns.

    Enhanced version with German language awareness and expanded analysis.
    """
    if not password:
        return {
            "score": 0, "label": "Weak", "length": 0,
            "character_types": 0, "entropy_bits": 0,
            "crack_time": "instant",
            "checklist": {
                "at_least_8": False, "at_least_12": False,
                "lowercase": False, "uppercase": False,
                "number": False, "symbol": False,
                "not_german_common": False,
            },
            "tips": ["Type a password to check its strength."],
            "analysis": {
                "german_common_percentage": 0,
                "pattern_types": [],
                "improvement_suggestions": [],
            },
        }

    length = len(password)
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"[0-9]", password))
    has_symbol = bool(re.search(r"[^A-Za-z0-9\s]", password))
    has_space = bool(re.search(r"\s", password))
    types = sum([has_lower, has_upper, has_digit, has_symbol])
    pool = (26 * has_lower + 26 * has_upper + 10 * has_digit
            + 33 * has_symbol + has_space)
    category_counts = {
        "lower": sum(char.isascii() and char.islower() for char in password),
        "upper": sum(char.isascii() and char.isupper() for char in password),
        "digit": sum(char.isascii() and char.isdigit() for char in password),
        "symbol": sum(not char.isascii() or not char.isalnum() for char in password
                      if not char.isspace()),
    }
    distinct_chars = len(set(password))

    lower = password.lower()
    raw_entropy = length * math.log2(pool) if pool else 0
    penalty = 0
    notes = []

    # Check common passwords (global)
    common_match = lower in COMMON_PASSWORDS
    if common_match:
        notes.append("common")
    elif any(common in lower for common in COMMON_PASSWORDS if len(common) >= 6):
        penalty += 35
        notes.append("common")

    # Check German-common passwords
    german_common = _is_german_common(lower)
    if german_common:
        notes.append("german_common")
        penalty += 20

    if len(set(password)) == 1:
        raw_entropy = min(raw_entropy, 1)
        notes.append("same")

    repeated_runs = [match.end() - match.start()
                     for match in re.finditer(r"(.)\1{2,}", password)]
    if repeated_runs:
        penalty += sum((run - 2) * 2.5 for run in repeated_runs)
        notes.append("repeat")

    sequence_run = 1
    sequence_direction = 0
    sequence_chars = 0
    for index in range(1, length):
        delta = ord(password[index]) - ord(password[index - 1])
        if delta in (-1, 1) and (sequence_direction == 0 or delta == sequence_direction):
            sequence_run += 1
            sequence_direction = delta
        else:
            if sequence_run >= 3:
                sequence_chars += sequence_run - 2
            sequence_run = 1
            sequence_direction = 0
    if sequence_run >= 3:
        sequence_chars += sequence_run - 2
    if sequence_chars:
        penalty += sequence_chars * 2.5
        notes.append("sequence")

    keyboard_matches = [seq for seq in SEQUENCES if seq in lower]
    if keyboard_matches:
        penalty += sum((len(seq) - 2) * 2.5 for seq in keyboard_matches)
        notes.append("sequence")

    if re.search(r"(19|20)\d\d", password):
        penalty += 8
        notes.append("year")

    for size in range(1, length // 2 + 1):
        if length % size == 0 and password[:size] * (length // size) == password:
            repeats = length // size
            if repeats > 1:
                penalty += min(30, (repeats - 1) * size * 2)
                notes.append("pattern")
            break

    type_entropy = 0
    if types > 1:
        for count in category_counts.values():
            if count:
                share = count / length
                type_entropy -= share * math.log2(share)
    balance_score = type_entropy / math.log2(types) * 15 if types > 1 else 0
    score = types * 12.5 + min(distinct_chars, 12) / 12 * 35 + balance_score
    if common_match:
        score = min(score, 5)
    elif "common" in notes:
        score = min(score, 30)
    if "same" in notes:
        score = min(score, 8)
    if repeated_runs:
        score -= min(18, len(repeated_runs) * 7)
    if "sequence" in notes:
        score -= 15
    if "year" in notes:
        score -= 8
    if "pattern" in notes:
        score -= 20
    if "german_common" in notes:
        score = min(score, 40)  # Penalize German common patterns
    score = max(0, min([0, 38, 64, 84, 100][types], round(score)))

    effective_entropy = max(0, raw_entropy - penalty)
    if common_match:
        effective_entropy = min(effective_entropy, 5)
    if "same" in notes:
        effective_entropy = min(effective_entropy, 1)
    if "german_common" in notes:
        effective_entropy = min(effective_entropy, 3)
    entropy = round(effective_entropy)

    # Label: Fair / Good / Strong / Very Strong (Weak below Fair)
    if score < 32:
        label = "Weak"
    elif score < 50:
        label = "Fair"
    elif score < 78:
        label = "Good"
    elif score < 90:
        label = "Strong"
    else:
        label = "Very Strong"

    if entropy > 1020:
        crack_time = "millions of years"
    else:
        seconds = (2 ** (entropy - 1)) / 1e10 if entropy else 0
        if seconds < 60:
            crack_time = "instant"
        elif seconds < 3600:
            crack_time = f"{round(seconds / 60)} minutes"
        elif seconds < 86400:
            crack_time = f"{round(seconds / 3600)} hours"
        elif seconds < 31536000:
            crack_time = f"{round(seconds / 86400)} days"
        elif seconds < 31536000 * 1000:
            crack_time = f"{round(seconds / 31536000)} years"
        else:
            years = seconds / 31536000
            if years < 1e6:
                crack_time = f"{round(years / 1000)}k years"
            elif years < 1e9:
                millions = years / 1e6
                crack_time = f"{millions:.1f}M years" if years < 1e7 else f"{round(millions)}M years"
            elif years < 1e12:
                crack_time = f"{years / 1e9:.1f}B years"
            else:
                crack_time = "Longer than the universe"

    # Generate enhancement suggestions based on findings
    improvement_suggestions = []
    if "common" in notes or "german_common" in notes:
        improvement_suggestions.append(
            "Avoid common words and patterns - attackers test these first"
        )
    if "same" in notes or "repeat" in notes:
        improvement_suggestions.append(
            "Break up repeated characters - they're easy to guess"
        )
    if "sequence" in notes:
        improvement_suggestions.append(
            "Remove sequential patterns like abc, 123, or qwerty"
        )
    if "year" in notes:
        improvement_suggestions.append(
            "Avoid using personal dates (birth years, anniversaries)"
        )
    if types < 4:
        improvement_suggestions.append(
            "Mix all four character types: lowercase, uppercase, numbers, symbols"
        )
    if distinct_chars < 10:
        improvement_suggestions.append(
            "Use more unique characters throughout the password"
        )
    if has_space:
        improvement_suggestions.append(
            "Consider removing spaces - they can be trimmed or cause issues"
        )

    # Pattern type analysis
    pattern_types = []
    if "common" in notes or "german_common" in notes:
        pattern_types.append("common_words")
    if "repeat" in notes:
        pattern_types.append("repetition")
    if "sequence" in notes:
        pattern_types.append("keyboard_sequences")
    if "year" in notes:
        pattern_types.append("dates")
    if "pattern" in notes:
        pattern_types.append("repeating_chunks")

    # German-specific tips
    german_tips = []
    if german_common:
        german_tips.append(
            "Avoid German common words like 'hallo', 'passwort', 'test' in passwords"
        )
    if has_lower and has_upper and has_digit and has_symbol:
        german_tips.append(
            "Excellent mix of character types - very secure against targeted attacks"
        )

    tips = []
    if "common" in notes:
        tips.append("This contains a common password or word pattern. Replace it with something unrelated.")
    if "german_common" in notes:
        tips.append(
            "Contains German common words/patterns. Use unrelated words or a passphrase."
        )
    if "same" in notes or "repeat" in notes:
        tips.append("Repeated characters or chunks are easy to guess. Avoid predictable repetition.")
    if "sequence" in notes:
        tips.append("Sequences like abc, 123, or qwerty are easy to guess. Break them up.")
    if "year" in notes:
        tips.append("Years are predictable. Avoid dates and other personal details.")
    if types < 4:
        tips.append("Mix character types to make the character set less predictable.")
    if distinct_chars < 10:
        tips.append("Use more distinct characters instead of repeating the same ones.")
    if not tips:
        tips.append("Good resistance to guessing. Keep it unique for every account.")

    return {
        "score": score,
        "label": label,
        "length": length,
        "character_types": types,
        "entropy_bits": entropy,
        "crack_time": crack_time,
        "checklist": {
            "at_least_8": length >= 8,
            "at_least_12": length >= 12,
            "lowercase": has_lower,
            "uppercase": has_upper,
            "number": has_digit,
            "symbol": has_symbol,
            "not_german_common": not german_common,
        },
        "tips": tips,
        "analysis": {
            "german_common_percentage": int(german_common * 30),  # Rough percentage
            "pattern_types": pattern_types,
            "improvement_suggestions": improvement_suggestions,
            "german_tips": german_tips,
        },
    }


def generate_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pwd) and any(c.isupper() for c in pwd)
                and any(c.isdigit() for c in pwd)
                and any(c in "!@#$%^&*" for c in pwd)):
            return pwd


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/check", methods=["POST"])
def api_check():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    return jsonify(check_strength(password))


@app.route("/api/generate", methods=["GET"])
def api_generate():
    length = request.args.get("length", default=16, type=int)
    length = max(8, min(64, length))
    pwd = generate_password(length)
    return jsonify({"password": pwd, **check_strength(pwd)})


if __name__ == "__main__":
    # Localhost only - runs on your own laptop
    app.run(host="127.0.0.1", port=5000, debug=False)
