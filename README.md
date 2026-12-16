<<<<<<< HEAD
# password-strength-checker
A Flask-based Password Strength Checker with a web dashboard.
=======
# Password Strength Checker — Python Flask Backend

A password strength checker website with a 3D motion background,
animations and transitions. Its character-variety rating uses character
types, distinct characters, and predictable patterns such as common
passwords, repetition, and sequences. Password length is intentionally
not part of that rating. It includes a live slider and status:
**Weak → Fair → Good → Strong → Very Strong**.

## Run it on your laptop (localhost)

You need Python installed. Check with `python --version`.

### Easy way (Windows)
Double-click **`Run.bat`** — it installs Flask, starts the server,
and you then open http://127.0.0.1:5000 in your browser.

### Manual way
Open a terminal in this folder and run:

```bash
pip install -r requirements.txt
python app.py
```

Then open in your browser:

```
http://127.0.0.1:5000
```

Press `Ctrl+C` in the terminal to stop the server.

## Project structure

```
password-strength-checker-flask/
├── app.py              ← Flask backend (strength logic + API)
├── requirements.txt    ← Flask dependency
├── Run.bat             ← one-click run on Windows
├── templates/
│   └── index.html      ← the website (3D background, slider, UI)
└── static/             ← for your own CSS/JS/images if you add any
```

## Backend API

The Python backend measures strength in `check_strength()` in `app.py`.

**POST /api/check**
```json
{ "password": "Sunrise#42" }
```
Returns score (0–100), label (Weak/Fair/Good/Strong/Very Strong),
length, character types, entropy bits, estimated crack time,
a checklist, and tips.

The score is based on character variety and predictable patterns; it does
not use password length. Length, entropy, and crack time are separate API
details and are not displayed as strength indicators in the website.

**GET /api/generate?length=16**
Returns a generated strong password plus its strength result.

## Privacy

Passwords are checked on your own laptop (localhost).
Nothing is sent to any outside server or saved.
>>>>>>> d469d48 (Initial commit: Password Strength Checker Flask)
