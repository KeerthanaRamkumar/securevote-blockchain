"""
app.py
Blockchain-backed voting system.

Flow:
  1. Voter registers (voter_id, name, email, password) then immediately
     registers a real biometric credential (WebAuthn) tied to their device's
     fingerprint/Face ID sensor.
  2. Voter logs in with email/voter_id + password, then solves a
     server-generated image CAPTCHA.
  3. Before the vote is accepted, the voter must re-authenticate with the
     SAME biometric sensor (WebAuthn assertion) — this is what stops one
     person from casting a vote on someone else's logged-in session, since
     the browser will only unlock the credential for the enrolled fingerprint.
  4. The vote is sealed into a block on the blockchain and the voter is
     flagged has_voted=1 so they cannot vote again.
  5. Admin logs in separately, sees live tallies pulled directly from the
     chain, can verify chain integrity, and can publish the final result.
"""

import os
import secrets
import string
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, jsonify, send_file, flash

import webauthn
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    UserVerificationRequirement,
    ResidentKeyRequirement,
    PublicKeyCredentialDescriptor,
)
from webauthn.helpers import bytes_to_base64url, base64url_to_bytes

import database as db
from blockchain import Blockchain
from captcha_gen import generate_captcha_text, render_captcha_image

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))

# ---- Relying Party config for WebAuthn ----
# IMPORTANT: RP_ID must match the domain the site is served from.
# "localhost" works for local testing. Change this to your real domain when you deploy
# (e.g. "your-voting-app.onrender.com"), and WEBAUTHN_ORIGIN must match exactly (scheme+host+port).
RP_ID = os.environ.get("RP_ID", "localhost")
RP_NAME = "Blockchain Voting System"
ORIGIN = os.environ.get("WEBAUTHN_ORIGIN", "http://localhost:5000")

db.init_db()
chain = Blockchain(storage_path=os.path.join(os.path.dirname(__file__), "chain.json"))


# ---------------------------------------------------------------------------
# Helpers / decorators
# ---------------------------------------------------------------------------

def voter_login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login_step1"))
        return f(*args, **kwargs)
    return wrapper


def admin_login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "admin_id" not in session:
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# Public / Home
# ---------------------------------------------------------------------------

@app.route("/")
def home():
    stats = {
        "voters": _count_registered_voters(),
        "votes": len(chain.get_votes()),
        "parties": len(db.get_all_parties()),
        "blocks": len(chain.chain),
    }
    return render_template("landing.html", stats=stats)


def _count_registered_voters():
    conn = db.get_db()
    row = conn.execute("SELECT COUNT(*) as cnt FROM users").fetchone()
    conn.close()
    return row["cnt"]


@app.route("/results")
def public_results():
    election = db.get_election_state()
    tally = chain.tally()
    return render_template("results.html", election=election, tally=tally)


# ---------------------------------------------------------------------------
# Voter registration (account + real biometric enrollment via WebAuthn)
# ---------------------------------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip().lower()
        voter_id = request.form["voter_id"].strip()
        name = request.form["name"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]

        if len(password) < 6:
            flash("Password must be at least 6 characters.", "error")
            return render_template("register.html")

        user_handle = secrets.token_hex(16)
        ok, err = db.create_user(username, voter_id, name, email, password, user_handle)
        if not ok:
            flash("Username, Voter ID, or email already registered.", "error")
            return render_template("register.html")

        # stash minimal info to finish biometric enrollment on next page
        session["pending_registration"] = {
            "voter_id": voter_id,
            "user_handle": user_handle,
        }
        return redirect(url_for("enroll_biometric"))

    return render_template("register.html")


@app.route("/enroll-biometric")
def enroll_biometric():
    pending = session.get("pending_registration")
    if not pending:
        return redirect(url_for("register"))
    return render_template("enroll_biometric.html", voter_id=pending["voter_id"])


@app.route("/webauthn/registration-options", methods=["POST"])
def webauthn_registration_options():
    pending = session.get("pending_registration")
    if not pending:
        return jsonify({"error": "No pending registration"}), 400

    options = webauthn.generate_registration_options(
        rp_id=RP_ID,
        rp_name=RP_NAME,
        user_id=bytes.fromhex(pending["user_handle"]),
        user_name=pending["voter_id"],
        user_display_name=pending["voter_id"],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,  # forces real biometric/PIN check
        ),
    )
    session["registration_challenge"] = bytes_to_base64url(options.challenge)
    return webauthn.options_to_json(options), 200, {"Content-Type": "application/json"}


@app.route("/webauthn/verify-registration", methods=["POST"])
def webauthn_verify_registration():
    pending = session.get("pending_registration")
    if not pending:
        return jsonify({"error": "No pending registration"}), 400

    credential = request.get_json()
    expected_challenge = base64url_to_bytes(session["registration_challenge"])

    try:
        verification = webauthn.verify_registration_response(
            credential=credential,
            expected_challenge=expected_challenge,
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
            require_user_verification=True,
        )
    except Exception as e:
        return jsonify({"error": str(e)}), 400

    user = db.get_user_by_login(pending["voter_id"])
    db.add_credential(
        user_id=user["id"],
        credential_id=verification.credential_id,
        public_key=verification.credential_public_key,
        sign_count=verification.sign_count,
    )

    session.pop("pending_registration", None)
    session.pop("registration_challenge", None)
    return jsonify({"verified": True})


# ---------------------------------------------------------------------------
# Voter login + CAPTCHA
# ---------------------------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login_step1():
    """Step 1 of login: username + CAPTCHA."""
    if request.method == "POST":
        username = request.form["username"].strip().lower()
        captcha_input = request.form.get("captcha", "").strip().upper()

        if captcha_input != session.get("captcha_text", ""):
            flash("Incorrect CAPTCHA. Please try again.", "error")
            return render_template("login.html")

        user = db.get_user_by_username(username)
        if not user:
            flash("Username not found.", "error")
            return render_template("login.html")

        session["login_username"] = username
        return redirect(url_for("login_step2"))

    return render_template("login.html")


@app.route("/login/verify", methods=["GET", "POST"])
def login_step2():
    """Step 2 of login: Voter ID + password."""
    username = session.get("login_username")
    if not username:
        return redirect(url_for("login_step1"))

    if request.method == "POST":
        voter_id = request.form["voter_id"].strip()
        password = request.form["password"]

        user = db.get_user_by_username(username)
        if not user or user["voter_id"] != voter_id or not db.verify_password(user, password):
            flash("Invalid Voter ID or password.", "error")
            return render_template("login_step2.html", username=username)

        session.pop("login_username", None)
        session["user_id"] = user["id"]
        session["voter_id"] = user["voter_id"]
        return redirect(url_for("dashboard"))

    return render_template("login_step2.html", username=username)


@app.route("/captcha-image")
def captcha_image():
    text = generate_captcha_text()
    session["captcha_text"] = text
    img_buf = render_captcha_image(text)
    return send_file(img_buf, mimetype="image/png")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login_step1"))


# ---------------------------------------------------------------------------
# Voter dashboard + voting (protected by second WebAuthn biometric check)
# ---------------------------------------------------------------------------

@app.route("/dashboard")
@voter_login_required
def dashboard():
    user = db.get_user_by_id(session["user_id"])
    parties = db.get_all_parties()
    already_voted = bool(user["has_voted"]) or chain.has_voter_voted(user["voter_id"])
    election = db.get_election_state()
    return render_template("vote.html", user=user, parties=parties, already_voted=already_voted, election=election)


@app.route("/webauthn/authentication-options", methods=["POST"])
@voter_login_required
def webauthn_authentication_options():
    user = db.get_user_by_id(session["user_id"])
    creds = db.get_credentials_for_user(user["id"])
    if not creds:
        return jsonify({"error": "No biometric credential enrolled for this account."}), 400

    allow_credentials = [
        PublicKeyCredentialDescriptor(id=c["credential_id"]) for c in creds
    ]

    options = webauthn.generate_authentication_options(
        rp_id=RP_ID,
        allow_credentials=allow_credentials,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    session["auth_challenge"] = bytes_to_base64url(options.challenge)
    return webauthn.options_to_json(options), 200, {"Content-Type": "application/json"}


@app.route("/webauthn/verify-authentication", methods=["POST"])
@voter_login_required
def webauthn_verify_authentication():
    credential = request.get_json()
    expected_challenge = base64url_to_bytes(session["auth_challenge"])

    raw_id = base64url_to_bytes(credential["rawId"]) if isinstance(credential.get("rawId"), str) else credential["rawId"]
    stored_cred = db.get_credential_by_id(raw_id)
    if not stored_cred or stored_cred["user_id"] != session["user_id"]:
        return jsonify({"error": "Credential does not match this account."}), 400

    try:
        verification = webauthn.verify_authentication_response(
            credential=credential,
            expected_challenge=expected_challenge,
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
            credential_public_key=stored_cred["public_key"],
            credential_current_sign_count=stored_cred["sign_count"],
            require_user_verification=True,
        )
    except Exception as e:
        return jsonify({"error": str(e)}), 400

    db.update_sign_count(raw_id, verification.new_sign_count)
    session["biometric_verified"] = True
    return jsonify({"verified": True})


@app.route("/cast-vote", methods=["POST"])
@voter_login_required
def cast_vote():
    if not session.get("biometric_verified"):
        return jsonify({"error": "Biometric verification required before voting."}), 403

    user = db.get_user_by_id(session["user_id"])
    if user["has_voted"] or chain.has_voter_voted(user["voter_id"]):
        return jsonify({"error": "You have already cast your vote."}), 400

    party = request.json.get("party")
    valid_parties = [p["name"] for p in db.get_all_parties()]
    if party not in valid_parties:
        return jsonify({"error": "Invalid party selection."}), 400

    block = chain.add_block({
        "type": "vote",
        "voter_id": user["voter_id"],
        "party": party,
    })
    db.mark_voted(user["id"])
    session.pop("biometric_verified", None)

    return jsonify({"success": True, "block_index": block.index, "block_hash": block.hash})


# ---------------------------------------------------------------------------
# Admin
# ---------------------------------------------------------------------------

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        admin = db.get_admin_by_username(username)
        if not admin or not db.verify_password(admin, password):
            flash("Invalid admin credentials.", "error")
            return render_template("admin_login.html")
        session["admin_id"] = admin["id"]
        return redirect(url_for("admin_dashboard"))
    return render_template("admin_login.html")


@app.route("/admin/logout")
def admin_logout():
    session.pop("admin_id", None)
    return redirect(url_for("admin_login"))


@app.route("/admin/dashboard")
@admin_login_required
def admin_dashboard():
    tally = chain.tally()
    parties = db.get_all_parties()
    votes = chain.get_votes()
    valid, error = chain.is_chain_valid()
    election = db.get_election_state()
    total_votes = len(votes)
    return render_template(
        "admin.html",
        tally=tally,
        parties=parties,
        votes=votes,
        chain_valid=valid,
        chain_error=error,
        election=election,
        total_votes=total_votes,
    )


@app.route("/admin/ledger")
@admin_login_required
def admin_ledger():
    return render_template("ledger.html", blocks=chain.to_public_list())


@app.route("/admin/publish", methods=["POST"])
@admin_login_required
def admin_publish():
    tally = chain.tally()
    if tally:
        winner = max(tally, key=tally.get)
    else:
        winner = "No votes cast"
    db.publish_results(winner)
    flash(f"Results published. Winner: {winner}", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/add-party", methods=["POST"])
@admin_login_required
def admin_add_party():
    name = request.form["name"].strip()
    symbol = request.form.get("symbol", "").strip()
    if name:
        db.add_party(name, symbol)
    return redirect(url_for("admin_dashboard"))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "1") == "1"
    app.run(debug=debug_mode, host="0.0.0.0", port=port)
