# AuthGuard – Login Attempt Monitor
<img width="1895" height="918" alt="image" src="https://github.com/user-attachments/assets/81287e8c-dd71-443b-807a-2a7e9acce7c6" />


## Overview
AuthGuard is a beginner-friendly, client-side cybersecurity simulation. It monitors failed logins, locks an account after repeated failures, raises security alerts and shows everything on an admin dashboard.

## Objectives
- Understand brute-force attacks and basic defences.
- Practise failed-attempt tracking, lockouts and activity logging with HTML, CSS and vanilla JavaScript.

## Features
- Login page with show/hide password, attempt counter and lockout notice
- 5 consecutive failures lock the account for 30 seconds (survives refresh)
- Rule-based alerts: 3 failures in 20 s, and 5 consecutive failures
- Activity log (username, status, type, date, time) with search and filter
- Dashboard cards, account status, security alerts panel
- Separate "Clear activity history" and "Reset failed counters" (neither bypasses an active lockout)

## Technologies
HTML5, CSS3, vanilla JavaScript, browser localStorage. No backend, no dependencies.

## Folder structure
```
authguard/
├── index.html
├── style.css
├── script.js
└── README.md
```

## How it works
1. `handleLogin()` reads the form, then checks `checkAccountLockout()`.
2. If locked, the attempt is blocked and logged.
3. Otherwise `validateCredentials()` compares against demo accounts.
4. Success resets the counter; failure runs `trackFailedAttempts()`, which runs `detectSuspiciousActivity()` and may call `lockAccount()`.
5. Lock state stores a `lockedUntil` timestamp in localStorage, so refreshing does not bypass it. A timer calls `unlockAccount()` when time is up.

## Brute-force attacks
An attacker tries many passwords against an account until one works. Common defences are lockouts, rate limiting, strong passwords and multi-factor authentication.

## Run it
Open `index.html` in a browser. Demo accounts: `admin` / `Admin@123`, `analyst` / `Analyst@123`.

## Test checklist
Correct login; one wrong password; five wrong passwords; locked state; attempt while locked; refresh while locked; wait 30 s for auto-unlock; login after unlock; counter reset; history shown and persisted; clear history while locked (lock stays).

## Screenshots
_Add screenshots here: login page, dashboard._

## Limitations
- Simulation only: localStorage can be edited by anyone with browser access, so it is **not production-secure**.
- It does not detect real network attacks; the rules only watch this page's login form.
- Credentials sit in the JavaScript source for demo purposes. Real authentication and rate limiting must be enforced on a backend.

## Future improvements
Backend API with hashed passwords, IP-based rate limiting, CAPTCHA, MFA, CSV export, charts.
