# Research-data-analysis-tool
Medical Kits / MedData Research Analytics
Flask research workspace with accounts, projects, CSV/Excel import, dataset preview, descriptive statistics, missing-data reporting, correlation matrix, download/delete tools, analysis log, and admin overview. Payment processing has been removed in this rebuild; analysis is unlimited in this MVP.
Run locally
Install Python 3.10+.
Create environment: python -m venv .venv
Activate (Windows: .venv\\Scripts\\activate; Linux/macOS: source .venv/bin/activate).
Install: pip install -r requirements.txt
Copy .env.example to .env; set a strong SECRET_KEY, admin email, and admin password.
Start: python app.py
Visit http://127.0.0.1:5000
Deploy
Run with gunicorn --bind 0.0.0.0:$PORT app:app. Use a persistent disk for the SQLite database and uploads. Enable HTTPS and set COOKIE_SECURE=1 when HTTPS is active.
Security notice
This is a prototype, not a validated clinical system. Do not upload identifiable patient data. For production healthcare use, perform privacy and security review, encrypt storage and backups, establish retention/deletion controls and access auditing, and comply with applicable laws and hosting requirements.
