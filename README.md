# SecureVote — Blockchain-Based Voting System with Real Biometric Verification

A working voting website built for a hackathon. It combines:

- A **real blockchain** (`blockchain.py`) — SHA-256 hash-chained blocks with
  proof-of-work. Every vote is sealed into a block. If anyone edits a past
  vote, that block's hash changes and breaks the chain — the admin dashboard
  has a live "Blockchain Integrity" check that detects this.
- **Real biometric verification** using **WebAuthn** (the same standard behind
  Windows Hello, Touch ID, and Android fingerprint unlock). This is NOT a
  simulated camera animation — it calls your device's actual fingerprint/Face
  ID sensor through the browser's native `navigator.credentials` API.
- A voter login with **email/Voter ID + password**, and a **server-generated
  image CAPTCHA** (drawn fresh with Pillow every time, not a third-party API).
- Two roles: **Voter** (casts one vote) and **Admin** (sees live tallies,
  verifies chain integrity, views the raw ledger, and publishes the winner).

## How the anti-fraud flow works

1. Voter registers an account, then immediately enrolls their device's real
   fingerprint/Face ID as a WebAuthn credential.
2. To vote: log in with password + CAPTCHA, pick a party, then verify with
   the SAME biometric sensor again, right before the vote submits.
3. The vote is sealed into a blockchain block, and the voter's account is
   flagged `has_voted`, which is checked on both the database AND the chain
   itself — so nobody can vote twice, even by editing browser state.

## Running it locally

```bash
cd voting_system
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open **http://localhost:5000** in a browser on a device that has a
fingerprint reader, Face ID, or Windows Hello set up (most modern laptops/
phones do). WebAuthn requires either `localhost` or `https://` — it will
NOT work over plain `http://` on a real domain or IP address.

- Voter flow: `http://localhost:5000/register` → enroll biometric → `/login` → vote.
- Admin flow: `http://localhost:5000/admin/login` (default: `admin` / `admin123`).

**Change the default admin password before your demo** — either edit it
directly in `voting.db` (table `admins`) or add a small script that calls
`werkzeug.security.generate_password_hash`.

## Deploying it for real (so judges can access it online)

WebAuthn cares about two settings in `app.py`:

```python
RP_ID = "localhost"                      # must equal the domain, no scheme/port
WEBAUTHN_ORIGIN = "http://localhost:5000" # must equal scheme+host+port exactly
```

If you deploy to, say, Render/Railway/PythonAnywhere at
`https://myvote-hackathon.onrender.com`, change these to:

```python
RP_ID = "myvote-hackathon.onrender.com"
WEBAUTHN_ORIGIN = "https://myvote-hackathon.onrender.com"
```

(You can also set these via the `RP_ID` / `WEBAUTHN_ORIGIN` environment
variables instead of editing the file.) HTTPS is required in production —
most PaaS providers give you this for free.

## Making it "always on" like Flipkart/Amazon (deploying online)

Running `python app.py` on your laptop only works while your laptop is on
and that terminal stays open — that's expected for local development, but
it's not how real websites work. To get a permanent link that works anytime,
from any device, without you starting anything, you need to **deploy** it to
a hosting platform. Here's the easiest free option:

### Deploy to Render (free tier, ~10 minutes)

1. Push this project to a **GitHub repository** (create one at github.com,
   upload these files, or use `git init` / `git add .` / `git commit` /
   `git push` if you're comfortable with git).
2. Go to **[render.com](https://render.com)** and sign up (free, can use GitHub login).
3. Click **New → Web Service**, connect your GitHub repo.
4. Render will detect Python. Set:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app --bind 0.0.0.0:$PORT` (already in `Procfile`, Render often auto-detects this)
5. Add an **Environment Variable**:
   - `RP_ID` = your Render URL's domain, e.g. `securevote-keerthana.onrender.com` (no `https://`, no trailing slash)
   - `WEBAUTHN_ORIGIN` = `https://securevote-keerthana.onrender.com` (the full URL, with `https://`)
   - `FLASK_DEBUG` = `0`
   (You'll only know the exact URL after the first deploy — deploy once, copy the URL Render gives you, then add these two variables and redeploy.)
6. Click **Deploy**. After a couple of minutes you'll get a permanent link like
   `https://securevote-keerthana.onrender.com` — this works on any device,
   any time, with real HTTPS, so biometric enrollment works everywhere too.

**Important caveat for a hackathon demo:** Render's free tier uses temporary
disk storage — your SQLite database (`voting.db`) and blockchain file
(`chain.json`) will reset if the service restarts or redeploys. This is fine
for a live demo, but don't rely on data surviving indefinitely on the free
tier. If judges need the data to persist long-term, mention this as a known
tradeoff, or upgrade to a paid tier with a persistent disk.



```
voting_system/
├── app.py                  # Flask routes: auth, WebAuthn, voting, admin
├── blockchain.py           # SHA-256 hash-chained blockchain + proof-of-work
├── database.py             # SQLite layer: users, admins, parties, credentials
├── captcha_gen.py          # Server-side image CAPTCHA generator (Pillow)
├── requirements.txt
├── static/
│   ├── css/style.css
│   └── js/webauthn-helpers.js   # base64url <-> ArrayBuffer helpers for WebAuthn
└── templates/
    ├── base.html, login.html, register.html, enroll_biometric.html
    ├── vote.html            # party selection + biometric re-check + submit
    ├── admin_login.html, admin.html, ledger.html, results.html
```

## Known limitations (good to mention in your presentation/report)

- This runs on Flask's built-in dev server — fine for a hackathon demo, but
  swap to Gunicorn/Waitress behind Nginx for anything beyond that.
- The blockchain here is a **single local chain file** (`chain.json`), not a
  distributed multi-node network — it demonstrates the *tamper-evidence*
  principle of blockchain (hash-chaining + proof-of-work) rather than
  decentralization across independent nodes. Mentioning this tradeoff
  explicitly is a good way to show judges you understand the difference.
- WebAuthn requires the voter's own device to have a biometric sensor. For
  devices without one, the browser will fall back to a PIN/security key
  prompt — voting still gets identity-bound authentication either way.
- Voter self-registration is used here since it's a demo; for a real
  election you'd want an admin-verified voter roll tied to a national ID
  system before enrollment.
