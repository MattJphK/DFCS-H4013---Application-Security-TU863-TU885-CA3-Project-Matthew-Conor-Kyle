"""Session-bound CSRF protection for all unsafe HTTP methods."""
import secrets
from flask import session, request, jsonify, make_response
from audit import audit_event


def csrf_token():
    token = session.get("csrf_token")
    if not isinstance(token, str) or not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def init_csrf_security(app):
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def validate_csrf():
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return
        expected = session.get("csrf_token")
        if request.path.startswith("/admin/api/"):
            supplied = request.headers.get("X-CSRF-Token", "")
        else:
            supplied = request.form.get("csrf_token", "")
        if (isinstance(expected, str) and expected and supplied
                and secrets.compare_digest(expected.encode("utf-8"), supplied.encode("utf-8"))):
            return
        audit_event("csrf_rejected", "denied", status=400)
        if request.path.startswith("/admin/api/"):
            return jsonify(error="Invalid security token. Refresh and retry."), 400
        response = make_response("Invalid or missing security token. Return to the previous page, refresh it and try again.", 400)
        response.headers["Cache-Control"] = "no-store"
        return response
