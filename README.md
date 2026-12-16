# Password Strength Analyzer

## What it does
(It Analyzes the passwords strength,suggests a strong password)

## Features
- (It checks length,uppercase,lowercase,numbers and symbols in password)
- (It suggests a random password when password is wear or refused)
- (It also stops reuse by saveing the strong passwords by hashing)

## How to run
1. Install Python
2. `python -m pip install -r requirements.txt`
3. `python analyzer.py`

## Security decisions
- (Saved passwords are stored as bcrypt hashes, not plain text)
- (Here also the breach check sends only the first 5 characters of the SHA-1 hash, never the passw)
- (`secrets` is used because `random` is predictable)

## Security testing
- Bandit flagged SHA-1 use and URL opening.SHA-1 is required by the breach service,so I marked it as not used for security.The URL is a fixed HTTPS address,so I reviewed and skipped that warning.
- pip-audit found no known vulnerabilities.
## What I learned
(I have learned how to build a password strength analyzser tool taht can help to see if our password is really strong or not,is it breached.I also learned how to use pip-audit,Bandit also to secure my code.It thaught the main thing that was how my password shoud be.)