# Password Toolkit

A small Flask-based full-stack web app for generating secure passwords, checking password strength, and saving only safe metadata to SQLite.

## Features

- Password generator with configurable length and character sets
- Password strength checker with score, label, and improvement suggestions
- SQLite storage for generated/check events without storing plain passwords
- Simple dark-mode UI with fetch-based interactions
- Optional history view for recent activity metadata

## Tech Stack

- Backend: Python, Flask
- Database: SQLite
- Frontend: HTML, CSS, minimal JavaScript

## Project Structure

```text
project-root/
├── app.py
├── templates/
│   └── index.html
├── static/
│   ├── style.css
│   └── script.js
├── database.db
└── requirements.txt
```

## Setup

1. Install dependencies:

```bash
pip install -r requirements.txt
```

2. Run the application:

```bash
python app.py
```

3. Open the app in your browser:

```text
http://127.0.0.1:5000
```

## Usage

### Password Generator

- Choose a length between 8 and 32
- Toggle uppercase, lowercase, numbers, and special characters
- Click **Generate Password**
- Use **Copy** to copy the result to your clipboard

### Password Strength Checker

- Paste or type a password into the checker
- Click **Check Strength**
- Review the score, label, meter, and suggestions

### History

- The home page shows recent activity metadata
- Only hashes and non-sensitive metadata are stored in SQLite

## API Endpoints

- `POST /generate-password`
- `POST /check-password`
- `GET /history`

See [docs/API.md](docs/API.md) for request and response details.

## Security Notes

- Plain passwords are not stored in the database
- Generated passwords are hashed before persistence
- Checked passwords are stored as hashes plus metadata only
- Password validation happens on the server side

## Notes

- The SQLite database file is created automatically on first run
- The app is intentionally kept small and beginner-friendly
- The UI is responsive and designed to stay simple
