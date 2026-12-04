# Notes Board

A small Flask + SQLite3 web app used to compare vulnerable and secure code (OWASP Top 10). Users can register, log in, post notes and search them.

> **Warning:** the `insecure` branch is deliberately vulnerable. Run it on your own computer only and never deploy it.

## Branches

| Branch | What it is |
|--------|------------|
| `main` | Base application |
| `insecure` | Version with deliberate vulnerabilities |
| `secure` | Version with the vulnerabilities fixed, plus logging |

## Requirements

- Python 3.10 or newer
- Git

## Setup

1. Clone the repository and choose a branch:

   ```bash
   git clone https://github.com/YOUR-USERNAME/notes-board.git
   cd notes-board
   git checkout main
   ```

   Replace `main` with `insecure` or `secure` to run those versions.

2. Create a virtual environment:

   ```bash
   python -m venv venv
   ```

3. Activate it:

   | System | Command |
   |--------|---------|
   | Windows (Command Prompt) | `venv\Scripts\activate` |
   | Windows (PowerShell) | `venv\Scripts\Activate.ps1` |
   | macOS / Linux | `source venv/bin/activate` |

   You should see `(venv)` at the start of your terminal prompt.

4. Install the dependencies:

   ```bash
   pip install -r requirements.txt
   ```

5. Start the app:

   ```bash
   python app.py
   ```

6. Open <http://127.0.0.1:5000> in your browser.

The database file `notes.db` is created and filled with demo data automatically the first time the app starts.

## Demo accounts

| Username | Password | Role |
|----------|----------|------|
| admin | adminJ123 | Admin |
| shrek | shrek123 | User |
| jake | jake123 | User |

## Switching branches

The branches store passwords differently, so reset the database every time you change branch:

1. Stop the app (Ctrl+C).
2. Delete the `notes.db` file.
3. Run `git checkout <branch>`.
4. Run `python app.py` again.

## Resetting the data

Stop the app, delete `notes.db`, and start the app again.

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `ModuleNotFoundError: No module named 'flask'` | The virtual environment is not active. Activate it and run `pip install -r requirements.txt`. |
| `Internal Server Error` | Read the error in the terminal. If it mentions a missing table, delete `notes.db` and restart. |
| Cannot log in after switching branch | Delete `notes.db` and restart. |
| `Address already in use` | Another copy is running. Stop it, or change `port=5000` at the bottom of `app.py`. |
| PowerShell blocks the activate script | Run `Set-ExecutionPolicy -Scope Process RemoteSigned`, then activate again. |

## Project structure

```
app.py Flask routes
db.py Database connection and demo data
schema.sql Table definitions
templates/ HTML pages
static/ CSS and JavaScript
requirements.txt Python dependencies
```
