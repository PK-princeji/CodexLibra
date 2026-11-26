try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from datetime import timedelta
from functools import wraps
import csv
import hmac
import io
import os
import random
import re
import secrets
import sqlite3
import subprocess
import tempfile
import time
from urllib.parse import parse_qs, urlparse
import uuid

import bleach
from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

import assistant
import config
import db
from intelligence_engine import behaviour_engine, recommendation_engine, search_engine
import mailer
import recommendations
import seed_data

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

UPLOAD_FOLDER = os.path.join(config.BASE_DIR, "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Security, Upload & Session Cookie Configuration
app.secret_key = config.SECRET_KEY
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB max PDF upload
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["SESSION_COOKIE_HTTPONLY"] = config.SESSION_COOKIE_HTTPONLY
app.config["SESSION_COOKIE_SAMESITE"] = config.SESSION_COOKIE_SAMESITE
app.config["SESSION_COOKIE_SECURE"] = config.SESSION_COOKIE_SECURE
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=config.SESSION_LIFETIME_HOURS)
app.config["SESSION_REFRESH_EACH_REQUEST"] = True
app.jinja_env.autoescape = True

# Initialize tables, run safe PRAGMA migrations, and seed CodexLibra catalog
ACTIVE_DB_BACKEND = db.init_db()

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,50}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MOBILE_RE = re.compile(r"^[0-9+\-\s]{10,15}$")
SAFE_LOCAL_UPLOAD_RE = re.compile(r"^/uploads/[A-Za-z0-9_.-]+\.pdf$")


def get_db_connection():
    """Preserve MySQL connection helper for direct callers."""
    return db.get_mysql_connection()


def sanitize_text(value, max_length=500, allow_newlines=False):
    """Strip HTML tags, remove unsafe control characters, and enforce max length."""
    if value is None:
        return ""
    cleaned = bleach.clean(str(value), tags=[], attributes={}, strip=True)
    if allow_newlines:
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", cleaned)
    else:
        cleaned = re.sub(r"[\x00-\x1f\x7f]", " ", cleaned)
        cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned.strip()[:max_length]


def sanitize_url(value):
    """Allow only http/https URLs, local /books/<id>, or validated /uploads/*.pdf paths."""
    raw = sanitize_text(value, max_length=500)
    if not raw:
        return ""
    if SAFE_LOCAL_UPLOAD_RE.match(raw) or re.match(r"^/books/\d+$", raw):
        return raw
    parsed = urlparse(raw)
    if parsed.scheme.lower() in ("http", "https") and parsed.netloc:
        return raw
    return None


def get_youtube_embed_url(url):
    """Convert YouTube watch/short URLs to embed URLs; return empty string if not YouTube."""
    if not url:
        return ""
    parsed = urlparse(url)
    host = parsed.netloc.lower()
    video_id = ""
    if "youtu.be" in host:
        video_id = parsed.path.strip("/").split("/")[0]
    elif "youtube.com" in host or "youtube-nocookie.com" in host:
        if parsed.path.startswith("/embed/"):
            video_id = parsed.path.split("/embed/", 1)[1].split("/")[0]
        elif parsed.path == "/watch":
            video_id = parse_qs(parsed.query).get("v", [""])[0]
        elif parsed.path.startswith("/shorts/"):
            video_id = parsed.path.split("/shorts/", 1)[1].split("/")[0]
    if video_id and re.match(r"^[A-Za-z0-9_-]{6,20}$", video_id):
        return f"https://www.youtube.com/embed/{video_id}"
    return ""


def _save_uploaded_pdf(file_storage):
    """Validate and save an uploaded PDF file into static/uploads/."""
    if not file_storage or not file_storage.filename:
        return None, None
    safe_name = secure_filename(file_storage.filename)
    if not safe_name.lower().endswith(".pdf"):
        return None, "Only .pdf files are allowed."

    header = file_storage.stream.read(5)
    file_storage.stream.seek(0)
    if header != b"%PDF-":
        return None, "Invalid PDF file signature."

    unique_name = f"{uuid.uuid4().hex[:12]}_{safe_name}"
    dest_path = os.path.join(UPLOAD_FOLDER, unique_name)
    file_storage.save(dest_path)
    return f"/uploads/{unique_name}", None


def _remove_local_upload(resource_url):
    """Delete a local uploaded PDF file if the resource_url points to /uploads/."""
    if resource_url and SAFE_LOCAL_UPLOAD_RE.match(resource_url):
        filename = os.path.basename(resource_url)
        target = os.path.join(UPLOAD_FOLDER, filename)
        if os.path.isfile(target):
            os.remove(target)


def _is_safe_redirect_url(target):
    if not target:
        return False
    parsed = urlparse(target)
    return parsed.scheme == "" and parsed.netloc == "" and target.startswith("/") and not target.startswith("//")


def get_csrf_token():
    """Get or create a per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _wants_json():
    return (
        request.headers.get("X-Requested-With") == "XMLHttpRequest"
        or request.accept_mimetypes.best == "application/json"
        or request.is_json
    )


@app.before_request
def protect_csrf():
    """Validate CSRF tokens on all state-changing HTTP requests."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        session_token = session.get("_csrf_token", "")
        submitted_token = (
            request.form.get("csrf_token")
            or request.headers.get("X-CSRFToken")
            or (request.get_json(silent=True) or {}).get("csrf_token")
            or ""
        )
        if not session_token or not submitted_token or not hmac.compare_digest(session_token, str(submitted_token)):
            if _wants_json():
                return jsonify({"ok": False, "error": "Invalid or missing CSRF token."}), 403
            abort(403, description="Invalid or missing CSRF token.")


@app.after_request
def add_security_headers(response):
    """Apply baseline XSS, clickjacking, MIME-sniffing, and CSP headers."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if not request.path.startswith("/static/") and not request.path.startswith("/uploads/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "img-src 'self' data:; "
        "frame-src 'self' https://www.youtube.com https://www.youtube-nocookie.com; "
        "object-src 'self'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'self'"
    )
    return response


def _normalize_course_level(val, default="BTech"):
    clean = sanitize_text(val, max_length=20).replace(".", "").strip().lower()
    mapping = {"diploma": "Diploma", "btech": "BTech", "gate": "GATE"}
    return mapping.get(clean, default)


def _normalize_branch(val, default="CSE"):
    clean = sanitize_text(val, max_length=20).upper()
    return clean if clean in seed_data.VALID_BRANCHES else default


def _normalize_semester(val, default="1"):
    digits = "".join(c for c in sanitize_text(val, max_length=10) if c.isdigit())
    return digits if digits in seed_data.VALID_SEMESTERS else default


def _normalize_target_job(val, branch="CSE"):
    valid = seed_data.BRANCH_TARGET_JOBS.get(branch, seed_data.BRANCH_TARGET_JOBS["GEN"])
    clean = sanitize_text(val, max_length=100)
    return clean if clean in valid else valid[0]


def get_current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    branch = session.get("branch", "CSE")
    return {
        "user_id": user_id,
        "username": session.get("username"),
        "email": session.get("email", ""),
        "mobile": session.get("mobile", ""),
        "full_name": session.get("full_name"),
        "registration_number": session.get("registration_number", ""),
        "college_name": session.get("college_name", ""),
        "batch_year": session.get("batch_year", ""),
        "role": session.get("role", "student"),
        "course_level": session.get("course_level", "BTech"),
        "branch": branch,
        "semester": session.get("semester", "1"),
        "target_job": session.get("target_job") or _normalize_target_job("", branch),
    }


def safe_route(fn):
    """Wrap route handlers in try-except so unexpected runtime errors render a safe 500 page."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except HTTPException:
            raise
        except Exception as exc:
            app.logger.exception("Unhandled error in %s: %s", fn.__name__, exc)
            if _wants_json():
                return jsonify({"ok": False, "error": "An internal server error occurred. Please try again."}), 500
            return (
                render_template(
                    "error.html",
                    error_code=500,
                    error_title="Internal Server Error",
                    error_message="Something went wrong while processing your request. Please try again later.",
                ),
                500,
            )

    return wrapper


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        uid = session.get("user_id")
        if not uid:
            if _wants_json():
                return jsonify({"ok": False, "error": "Please login first.", "login_url": url_for("login")}), 401
            flash("Please login to continue.", "error")
            return redirect(url_for("login", next=request.path))
        user_state = db.query_one("SELECT is_active FROM users WHERE user_id = ?", (uid,))
        if not user_state or int(user_state.get("is_active", 1)) == 0:
            session.clear()
            msg = "Your account has been deactivated by an Administrator."
            if _wants_json():
                return jsonify({"ok": False, "error": msg, "login_url": url_for("login")}), 403
            flash(msg, "error")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            if _wants_json():
                return jsonify({"ok": False, "error": "Forbidden: Admin access required."}), 403
            abort(403, description="Forbidden: Admin access required.")
        return fn(*args, **kwargs)

    return wrapper


@app.context_processor
def inject_globals():
    return {
        "current_user": get_current_user(),
        "db_backend": db.get_active_backend(),
        "csrf_token": get_csrf_token(),
        "brand_name": "CodexLibra",
        "brand_tagline": "Beyond Books. Beyond Management. Towards Intelligent Learning.",
        "brand_org": "CodexElite",
        "brand_email": "codexelite26@gmail.com",
        "brand_handle": "@codexelite_tech",
        "branch_target_jobs": seed_data.BRANCH_TARGET_JOBS,
    }


def _set_user_session(user_row):
    csrf_token = get_csrf_token()
    session.clear()
    session.permanent = True
    session["_csrf_token"] = csrf_token
    branch = user_row.get("branch", "CSE")
    session["user_id"] = user_row["user_id"]
    session["username"] = user_row["username"]
    session["email"] = user_row.get("email", "")
    session["mobile"] = user_row.get("mobile", "")
    session["full_name"] = user_row["full_name"]
    session["registration_number"] = user_row.get("registration_number", "")
    session["college_name"] = user_row.get("college_name", "")
    session["batch_year"] = user_row.get("batch_year", "")
    session["role"] = user_row["role"]
    session["course_level"] = user_row.get("course_level", "BTech")
    session["branch"] = branch
    session["semester"] = _normalize_semester(user_row.get("semester", "1"))
    session["target_job"] = _normalize_target_job(user_row.get("target_job", ""), branch)


def _enrich_media_fields(items):
    for item in items:
        item["embed_url"] = get_youtube_embed_url(item.get("url", ""))
        item["is_local_pdf"] = bool(SAFE_LOCAL_UPLOAD_RE.match(item.get("url") or ""))
    return items


def _fetch_codex_context():
    current_user = get_current_user()
    branches = db.query_all("SELECT branch_id, code, name, description FROM branches ORDER BY branch_id")
    feed = recommendation_engine.get_adaptive_feed(user=current_user, limit=6)

    for key in ("recommended", "because_items", "continue_learning", "trending_in_branch", "learning_path", "physical_books"):
        _enrich_media_fields(feed[key])

    all_resources = search_engine.search_resources(user=current_user)
    _enrich_media_fields(all_resources)

    user_book_requests = {}
    my_issues = []
    if current_user:
        rows = db.query_all(
            """
            SELECT ib.issue_id, ib.book_id, ib.resource_id, ib.status, ib.requested_at, b.title, b.author
            FROM issued_books ib
            JOIN books b ON b.book_id = ib.book_id
            WHERE ib.user_id = ?
            ORDER BY ib.issue_id DESC
            """,
            (current_user["user_id"],),
        )
        my_issues = rows
        for row in rows:
            if row["status"] in ("pending", "approved"):
                if row["book_id"] not in user_book_requests:
                    user_book_requests[row["book_id"]] = row["status"]
                if row.get("resource_id") and f"res_{row['resource_id']}" not in user_book_requests:
                    user_book_requests[f"res_{row['resource_id']}"] = row["status"]

    initial_query = sanitize_text(request.args.get("q", ""), max_length=150)
    return {
        "feed": feed,
        "resources": all_resources,
        "branches": branches,
        "semesters": list(seed_data.VALID_SEMESTERS),
        "resource_types": list(seed_data.VALID_RESOURCE_TYPES),
        "difficulties": list(seed_data.VALID_DIFFICULTIES),
        "default_branch": current_user["branch"] if (current_user and not initial_query) else "ALL",
        "default_level": current_user["course_level"] if (current_user and not initial_query) else "ALL",
        "initial_query": initial_query,
        "user_requests": user_book_requests,
        "my_issues": my_issues,
    }


def fetch_books(search_query="", subject=""):
    """Fetch physical library books filtered by optional search query and subject."""
    clauses = []
    params = []
    clean_subject = sanitize_text(subject, max_length=100)
    clean_query = sanitize_text(search_query, max_length=150)

    if clean_subject and clean_subject.lower() != "all":
        clauses.append("subject = ?")
        params.append(clean_subject)
    if clean_query:
        like_val = f"%{clean_query}%"
        clauses.append("(LOWER(title) LIKE LOWER(?) OR LOWER(author) LIKE LOWER(?) OR LOWER(subject) LIKE LOWER(?))")
        params.extend([like_val, like_val, like_val])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT book_id, title, author, subject, available_copies, preview_text FROM books {where_sql} ORDER BY book_id"
    return db.query_all(sql, tuple(params)), db.get_active_backend()


@app.route("/uploads/<path:filename>")
@safe_route
def serve_uploaded_pdf(filename):
    safe_name = secure_filename(filename)
    if not safe_name.lower().endswith(".pdf"):
        abort(404)
    return send_from_directory(UPLOAD_FOLDER, safe_name, mimetype="application/pdf", as_attachment=False)


@app.route("/")
@safe_route
def home():
    search_query = sanitize_text(request.args.get("q", ""), max_length=150)
    selected_subject = sanitize_text(request.args.get("subject", "All"), max_length=100) or "All"
    books, _ = fetch_books(search_query=search_query, subject=selected_subject)
    subject_rows = db.query_all("SELECT DISTINCT subject FROM books ORDER BY subject")
    subjects = [row["subject"] for row in subject_rows]
    ctx = _fetch_codex_context()
    return render_template(
        "index.html",
        books=books,
        subjects=subjects,
        search_query=search_query,
        selected_subject=selected_subject,
        **ctx,
    )


@app.route("/learning")
@app.route("/study-hub")
@safe_route
def learning():
    ctx = _fetch_codex_context()
    return render_template("learning.html", **ctx)


@app.route("/api/resources")
@app.route("/api/materials")
@safe_route
def api_resources():
    query = sanitize_text(request.args.get("q", ""), max_length=150)
    branch = sanitize_text(request.args.get("branch", "ALL"), max_length=20).upper() or "ALL"
    level = sanitize_text(request.args.get("level", "ALL"), max_length=20) or "ALL"
    semester = sanitize_text(request.args.get("semester", "ALL"), max_length=20) or "ALL"
    r_type = sanitize_text(request.args.get("type", "ALL"), max_length=30) or "ALL"
    difficulty = sanitize_text(request.args.get("difficulty", "ALL"), max_length=30) or "ALL"

    rows = search_engine.search_resources(
        query=query,
        branch=branch,
        semester=semester,
        r_type=r_type,
        difficulty=difficulty,
        course_level=level,
        user=get_current_user(),
    )
    _enrich_media_fields(rows)
    return jsonify({"ok": True, "count": len(rows), "resources": rows, "materials": rows})


@app.route("/api/search-suggestions")
@safe_route
def api_search_suggestions():
    q = sanitize_text(request.args.get("q", ""), max_length=100)
    suggestions = search_engine.get_autocomplete_suggestions(q, user=get_current_user(), limit=8)
    return jsonify({"ok": True, "suggestions": suggestions})


@app.route("/api/related-books")
@safe_route
def api_related_books():
    subject = sanitize_text(request.args.get("subject", ""), max_length=120)
    title = sanitize_text(request.args.get("title", ""), max_length=200)
    books = recommendations.get_related_books(subject_name=subject, title=title, limit=3)
    return jsonify({"ok": True, "books": books})


@app.route("/api/activity", methods=["POST"])
@app.route("/api/behaviour/track", methods=["POST"])
@safe_route
@login_required
def api_track_behaviour():
    data = request.get_json(silent=True) or request.form
    action_type = sanitize_text(data.get("action_type", ""), max_length=30).lower()
    raw_res_id = data.get("resource_id")
    res_id = int(raw_res_id) if raw_res_id is not None and str(raw_res_id).isdigit() else None
    search_query = sanitize_text(data.get("search_query", ""), max_length=200)
    completion_pct = data.get("completion_pct", 0)
    try:
        pct = int(completion_pct)
    except (ValueError, TypeError):
        pct = 0

    res = behaviour_engine.track_event(
        session["user_id"],
        action_type,
        resource_id=res_id,
        search_query=search_query,
        completion_pct=pct,
    )
    if not res.get("ok"):
        return jsonify(res), 400
    return jsonify(res)


@app.route("/bookmarks/<int:resource_id>/toggle", methods=["POST"])
@safe_route
@login_required
def toggle_bookmark(resource_id):
    res = behaviour_engine.track_event(session["user_id"], "bookmark", resource_id=resource_id)
    if not res.get("ok"):
        if _wants_json():
            return jsonify(res), 404
        flash(res.get("error", "Resource not found."), "error")
        return redirect(url_for("home"))

    bookmarked = res["bookmarked"]
    msg = "Saved to My Library." if bookmarked else "Removed from My Library."
    if _wants_json():
        return jsonify({"ok": True, "bookmarked": bookmarked, "message": msg})
    flash(msg, "success")
    next_url = request.form.get("next") or request.referrer
    if next_url and urlparse(next_url).path in ("/", "/learning", "/study-hub", "/login", "/profile"):
        return redirect(urlparse(next_url).path)
    return redirect(url_for("home"))


@app.route("/resources/<int:resource_id>/download")
@app.route("/materials/<int:resource_id>/download")
@safe_route
def download_resource_summary(resource_id):
    res_item = db.query_one("SELECT * FROM resources WHERE id = ?", (resource_id,))
    if not res_item:
        flash("Resource not found.", "error")
        return redirect(url_for("home"))

    notes_body = (res_item.get("full_content") or "").strip() or seed_data.build_detailed_full_content(res_item)
    safe_name = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in res_item["title"]).strip("_") or "codexlibra_notes"
    content = (
        f"CodexLibra Study Notes | {res_item['title']}\n"
        f"Branch: {res_item['branch']} | Level: {res_item['course_level']} | Sem: {res_item['semester']} | Type: {res_item['type']} | Difficulty: {res_item['difficulty']}\n"
        f"Source: {res_item['source_platform']} ({res_item['author_or_faculty']})\n"
        f"Tags: {res_item['tags']}\n"
        f"Reference Link: {res_item['url']}\n"
        f"{'=' * 64}\n\n"
        f"{res_item['description']}\n\n"
        f"{notes_body}\n"
    )
    return Response(
        content,
        mimetype="text/plain",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}.txt"'},
    )


@app.route("/resources/<int:resource_id>/print")
@safe_route
def print_resource_notes(resource_id):
    res_item = db.query_one("SELECT * FROM resources WHERE id = ?", (resource_id,))
    if not res_item:
        abort(404)
    notes_body = (res_item.get("full_content") or "").strip() or seed_data.build_detailed_full_content(res_item)
    return render_template("print_notes.html", resource=res_item, notes_body=notes_body)


@app.route("/api/books")
@safe_route
def api_books():
    search_query = sanitize_text(request.args.get("q", ""), max_length=150)
    selected_subject = sanitize_text(request.args.get("subject", "All"), max_length=100) or "All"
    books, backend = fetch_books(search_query=search_query, subject=selected_subject)
    user_requests = {}
    if session.get("user_id"):
        rows = db.query_all(
            "SELECT book_id, status FROM issued_books WHERE user_id = ? AND status IN ('pending', 'approved')",
            (session["user_id"],),
        )
        for row in rows:
            user_requests[row["book_id"]] = row["status"]
    for book in books:
        book["user_request_status"] = user_requests.get(book["book_id"])
    return jsonify({"ok": True, "backend": backend, "books": books})


@app.route("/api/books/<int:book_id>")
@safe_route
def api_book_detail(book_id):
    book = db.query_one(
        "SELECT book_id, title, author, subject, available_copies, preview_text FROM books WHERE book_id = ?",
        (book_id,),
    )
    if not book:
        return jsonify({"ok": False, "error": "Book not found."}), 404
    return jsonify({"ok": True, "book": book})


@app.route("/books/<int:book_id>")
@safe_route
def book_preview_page(book_id):
    book = db.query_one(
        "SELECT book_id, title, author, subject, available_copies, preview_text FROM books WHERE book_id = ?",
        (book_id,),
    )
    if not book:
        flash("Book not found.", "error")
        return redirect(url_for("home"))

    req_status = None
    if session.get("user_id"):
        row = db.query_one(
            "SELECT status FROM issued_books WHERE book_id = ? AND user_id = ? AND status IN ('pending', 'approved') ORDER BY issue_id DESC LIMIT 1",
            (book_id, session["user_id"]),
        )
        req_status = row["status"] if row else None

    return render_template("book_preview.html", book=book, req_status=req_status)


@app.route("/resources/<int:resource_id>/issue", methods=["POST"])
@safe_route
@login_required
def issue_resource_book(resource_id):
    user_id = session["user_id"]
    res_item = db.query_one(
        "SELECT id, title, author_or_faculty, branch, type, stock_count, url, description FROM resources WHERE id = ?",
        (resource_id,),
    )
    if not res_item or res_item["type"] != "Book":
        msg = "Physical book not found."
        if _wants_json():
            return jsonify({"ok": False, "error": msg}), 404
        flash(msg, "error")
        return redirect(url_for("home"))

    if int(res_item["stock_count"] or 0) <= 0:
        msg = f"'{res_item['title']}' is currently out of stock."
        if _wants_json():
            return jsonify({"ok": False, "error": msg}), 400
        flash(msg, "error")
        return redirect(url_for("home"))

    # Link to corresponding physical books row if present, or create one safely
    book_id = None
    if res_item["url"] and res_item["url"].startswith("/books/"):
        maybe_id = res_item["url"].rsplit("/", 1)[-1]
        if maybe_id.isdigit():
            row = db.query_one("SELECT book_id, available_copies FROM books WHERE book_id = ?", (int(maybe_id),))
            if row:
                book_id = row["book_id"]

    if not book_id:
        row = db.query_one("SELECT book_id FROM books WHERE title = ?", (res_item["title"],))
        if row:
            book_id = row["book_id"]
        else:
            book_id = db.execute_db(
                "INSERT INTO books (title, author, subject, available_copies, preview_text) VALUES (?, ?, ?, ?, ?)",
                (res_item["title"], res_item["author_or_faculty"] or "CodexLibra", res_item["branch"], res_item["stock_count"], res_item["description"]),
            )

    existing = db.query_one(
        "SELECT issue_id, status FROM issued_books WHERE (resource_id = ? OR book_id = ?) AND user_id = ? AND status IN ('pending', 'approved')",
        (resource_id, book_id, user_id),
    )
    if existing:
        msg = f"You already have a {existing['status']} issue request for '{res_item['title']}'."
        if _wants_json():
            return jsonify({"ok": False, "error": msg, "status": existing["status"]}), 400
        flash(msg, "error")
        return redirect(url_for("home"))

    issue_id = db.execute_db(
        "INSERT INTO issued_books (book_id, resource_id, user_id, status, requested_at) VALUES (?, ?, ?, ?, ?)",
        (book_id, resource_id, user_id, "pending", config.now_ist_display()),
    )
    behaviour_engine.track_event(user_id, "issue", resource_id=resource_id)

    msg = f"Issue request #{issue_id} submitted for '{res_item['title']}'."
    if _wants_json():
        return jsonify({"ok": True, "message": msg, "issue_id": issue_id, "status": "pending"})
    flash(msg, "success")
    return redirect(url_for("home"))


@app.route("/issue-request/<int:book_id>", methods=["POST"])
@safe_route
@login_required
def issue_request(book_id):
    user_id = session["user_id"]
    book = db.query_one("SELECT book_id, title, available_copies FROM books WHERE book_id = ?", (book_id,))
    if not book:
        if _wants_json():
            return jsonify({"ok": False, "error": "Book not found."}), 404
        flash("Book not found.", "error")
        return redirect(url_for("home"))

    if int(book["available_copies"] or 0) <= 0:
        msg = "This book is currently out of stock."
        if _wants_json():
            return jsonify({"ok": False, "error": msg}), 400
        flash(msg, "error")
        return redirect(url_for("home"))

    existing = db.query_one(
        "SELECT issue_id, status FROM issued_books WHERE book_id = ? AND user_id = ? AND status IN ('pending', 'approved')",
        (book_id, user_id),
    )
    if existing:
        msg = f"You already have a {existing['status']} request for '{book['title']}'."
        if _wants_json():
            return jsonify({"ok": False, "error": msg, "status": existing["status"]}), 400
        flash(msg, "error")
        return redirect(url_for("home"))

    linked_res = db.query_one("SELECT id FROM resources WHERE url = ? AND type = 'Book'", (f"/books/{book_id}",))
    res_id = linked_res["id"] if linked_res else None
    issue_id = db.execute_db(
        "INSERT INTO issued_books (book_id, resource_id, user_id, status, requested_at) VALUES (?, ?, ?, ?, ?)",
        (book_id, res_id, user_id, "pending", config.now_ist_display()),
    )
    if res_id:
        behaviour_engine.track_event(user_id, "issue", resource_id=res_id)

    msg = f"Issue request submitted for '{book['title']}' (Request #{issue_id})."
    if _wants_json():
        return jsonify({"ok": True, "message": msg, "issue_id": issue_id, "status": "pending"})
    flash(msg, "success")
    return redirect(url_for("home"))


def _get_profile_context():
    if not session.get("user_id"):
        return [], [], []
    uid = session["user_id"]
    saved_materials = db.query_all(
        """
        SELECT r.id AS material_id, r.id, r.title, r.type AS material_type, r.course_level AS level,
               r.branch AS branch_code, r.semester, r.difficulty, r.source_platform, r.url AS resource_url,
               r.description AS summary_notes, ri.is_liked, ri.completion_pct
        FROM resource_interactions ri
        JOIN resources r ON r.id = ri.resource_id
        WHERE ri.user_id = ? AND ri.is_bookmarked = 1
        ORDER BY ri.id DESC
        """,
        (uid,),
    )
    my_issues = db.query_all(
        """
        SELECT ib.issue_id, ib.status, ib.requested_at, b.book_id, b.title, b.author
        FROM issued_books ib
        JOIN books b ON b.book_id = ib.book_id
        WHERE ib.user_id = ?
        ORDER BY ib.issue_id DESC
        """,
        (uid,),
    )
    interest_profile = behaviour_engine.get_user_interest_profile(uid)
    top_tags = list(interest_profile.get("tag_weights", {}).keys())[:10]
    return saved_materials, my_issues, top_tags


@app.template_filter("ist_time")
def ist_time_filter(val):
    return config.format_ist_timestamp(val)


def _create_and_send_otp(email, purpose):
    otp_code = f"{secrets.randbelow(900000) + 100000}"
    expires_at = config.now_ist_epoch() + 600  # 10 minutes IST
    db.execute_db("UPDATE otp_verifications SET used = 1 WHERE LOWER(email) = LOWER(?) AND purpose = ? AND used = 0", (email, purpose))
    db.execute_db(
        "INSERT INTO otp_verifications (email, otp_code, purpose, expires_at, used, created_at) VALUES (?, ?, ?, ?, 0, ?)",
        (email, otp_code, purpose, expires_at, config.now_ist_display()),
    )
    label = "Signup Verification" if purpose == "signup" else "Password Reset"
    return mailer.send_otp_email(email, otp_code, purpose=label)


def _verify_otp_record(email, otp_code, purpose):
    clean_otp = sanitize_text(otp_code, max_length=10)
    if not clean_otp.isdigit() or len(clean_otp) != 6:
        return False, "Please enter a valid 6-digit numeric OTP."
    row = db.query_one(
        """
        SELECT id, otp_code, expires_at
        FROM otp_verifications
        WHERE LOWER(email) = LOWER(?) AND purpose = ? AND used = 0
        ORDER BY id DESC LIMIT 1
        """,
        (email, purpose),
    )
    if not row:
        return False, "No active OTP found. Please request a new OTP."
    if config.now_ist_epoch() > int(row["expires_at"]):
        return False, "OTP has expired (10-minute limit). Please request a new OTP."
    if not hmac.compare_digest(row["otp_code"], clean_otp):
        return False, "Incorrect OTP code. Please try again."
    db.execute_db("UPDATE otp_verifications SET used = 1 WHERE id = ?", (row["id"],))
    return True, None


@app.route("/login", methods=["GET", "POST"])
@safe_route
def login():
    if request.method == "POST":
        identifier = sanitize_text(request.form.get("username", ""), max_length=150)
        password = request.form.get("password", "")
        if not identifier or not password:
            flash("Email/Username and password are required.", "error")
            return render_template("login.html", mode="login", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)

        user = db.query_one(
            """
            SELECT user_id, username, email, mobile, full_name, registration_number, college_name, batch_year,
                   password_hash, role, course_level, branch, semester, target_job, is_verified, is_active
            FROM users
            WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)
            LIMIT 1
            """,
            (identifier, identifier),
        )
        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid email/username or password.", "error")
            return render_template("login.html", mode="login", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)

        if int(user.get("is_active", 1)) == 0:
            flash("Your account has been suspended/blocked by an Administrator.", "error")
            return render_template("login.html", mode="login", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)

        if int(user.get("is_verified", 1)) == 0:
            session["pending_verify_email"] = user["email"]
            mail_res = _create_and_send_otp(user["email"], "signup")
            if mail_res.get("sent"):
                flash("Your email is not verified yet. A fresh 6-digit OTP has been sent to your email.", "error")
            else:
                flash(f"Account pending verification, but OTP email failed: {mail_res.get('error')}", "error")
            return redirect(url_for("verify_otp"))

        _set_user_session(user)
        flash(f"Welcome to CodexLibra, {user['full_name']} ({user['role'].title()})!", "success")
        next_url = request.args.get("next") or request.form.get("next")
        if _is_safe_redirect_url(next_url):
            return redirect(next_url)
        return redirect(url_for("admin") if user["role"] == "admin" else url_for("home"))

    saved_materials, my_issues, top_tags = _get_profile_context()
    cu = get_current_user()
    target_guide = recommendation_engine.get_target_job_subjects(cu["branch"], cu["target_job"]) if cu else None
    mode = "signup" if request.args.get("mode") == "signup" else "login"
    return render_template("login.html", mode=mode, saved_materials=saved_materials, my_issues=my_issues, top_tags=top_tags, target_guide=target_guide)


@app.route("/profile")
@safe_route
@login_required
def profile():
    saved_materials, my_issues, top_tags = _get_profile_context()
    cu = get_current_user()
    target_guide = recommendation_engine.get_target_job_subjects(cu["branch"], cu["target_job"])
    return render_template("login.html", mode="profile", saved_materials=saved_materials, my_issues=my_issues, top_tags=top_tags, target_guide=target_guide)


@app.route("/profile/update", methods=["POST"])
@safe_route
@login_required
def update_profile():
    full_name = sanitize_text(request.form.get("full_name", ""), max_length=120)
    mobile = sanitize_text(request.form.get("mobile", session.get("mobile", "")), max_length=20)
    registration_number = sanitize_text(
        request.form.get("registration_number", session.get("registration_number", "")),
        max_length=60,
    ).upper()
    college_name = sanitize_text(
        request.form.get("college_name", session.get("college_name", "")),
        max_length=180,
    )
    batch_year = sanitize_text(
        request.form.get("batch_year", session.get("batch_year", "")),
        max_length=30,
    )
    course_level = _normalize_course_level(request.form.get("course_level", "BTech"))
    branch = _normalize_branch(request.form.get("branch", "CSE"))
    semester = _normalize_semester(request.form.get("semester", "1"))
    target_job = _normalize_target_job(request.form.get("target_job", ""), branch)

    if not full_name:
        if _wants_json():
            return jsonify({"ok": False, "error": "Full name cannot be empty."}), 400
        flash("Full name cannot be empty.", "error")
        return redirect(url_for("profile"))

    if registration_number:
        dup_reg = db.query_one(
            "SELECT user_id FROM users WHERE LOWER(registration_number) = LOWER(?) AND user_id != ?",
            (registration_number, session["user_id"]),
        )
        if dup_reg:
            msg = "This Registration Number is already linked to another student account."
            if _wants_json():
                return jsonify({"ok": False, "error": msg}), 400
            flash(msg, "error")
            return redirect(url_for("profile"))

    db.execute_db(
        """
        UPDATE users
        SET full_name = ?, mobile = ?, registration_number = ?, college_name = ?, batch_year = ?,
            course_level = ?, branch = ?, semester = ?, target_job = ?
        WHERE user_id = ?
        """,
        (
            full_name,
            mobile,
            registration_number,
            college_name,
            batch_year,
            course_level,
            branch,
            semester,
            target_job,
            session["user_id"],
        ),
    )
    session["full_name"] = full_name
    session["mobile"] = mobile
    session["registration_number"] = registration_number
    session["college_name"] = college_name
    session["batch_year"] = batch_year
    session["course_level"] = course_level
    session["branch"] = branch
    session["semester"] = semester
    session["target_job"] = target_job

    if _wants_json():
        return jsonify(
            {
                "ok": True,
                "message": "Profile preferences updated.",
                "profile": {
                    "full_name": full_name,
                    "mobile": mobile,
                    "registration_number": registration_number,
                    "college_name": college_name,
                    "batch_year": batch_year,
                    "course_level": course_level,
                    "branch": branch,
                    "semester": semester,
                    "target_job": target_job,
                },
            }
        )
    flash(f"Profile updated ({course_level} • {branch} • Sem {semester} • Goal: {target_job}).", "success")
    return redirect(url_for("profile"))


@app.route("/signup", methods=["GET", "POST"])
@safe_route
def signup():
    if request.method == "GET":
        saved_materials, my_issues, top_tags = _get_profile_context()
        cu = get_current_user()
        target_guide = recommendation_engine.get_target_job_subjects(cu["branch"], cu["target_job"]) if cu else None
        return render_template("login.html", mode="signup", saved_materials=saved_materials, my_issues=my_issues, top_tags=top_tags, target_guide=target_guide)

    full_name = sanitize_text(request.form.get("full_name", ""), max_length=120)
    email = sanitize_text(request.form.get("email", ""), max_length=150).lower()
    raw_username = sanitize_text(request.form.get("username", ""), max_length=50)
    mobile = sanitize_text(request.form.get("mobile", ""), max_length=20)
    registration_number = sanitize_text(request.form.get("registration_number", ""), max_length=60).upper()
    college_name = sanitize_text(request.form.get("college_name", ""), max_length=180)
    batch_year = sanitize_text(request.form.get("batch_year", ""), max_length=30)
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")
    course_level = _normalize_course_level(request.form.get("course_level", "BTech"))
    branch = _normalize_branch(request.form.get("branch", "CSE"))
    semester = _normalize_semester(request.form.get("semester", "1"))
    target_job = _normalize_target_job(request.form.get("target_job", ""), branch)
    role = "student"

    if not full_name or not email or not password:
        flash("Please fill in full name, email, and password.", "error")
        return render_template("login.html", mode="signup", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)
    if not EMAIL_RE.match(email):
        flash("Please enter a valid email address.", "error")
        return render_template("login.html", mode="signup", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)
    if mobile and not MOBILE_RE.match(mobile):
        flash("Please enter a valid 10-digit mobile number.", "error")
        return render_template("login.html", mode="signup", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)
    if len(password) < 6:
        flash("Password must be at least 6 characters.", "error")
        return render_template("login.html", mode="signup", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)
    if password != confirm_password:
        flash("Passwords do not match.", "error")
        return render_template("login.html", mode="signup", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)

    username = raw_username if (raw_username and USERNAME_RE.match(raw_username)) else email

    existing_email = db.query_one("SELECT user_id, is_verified FROM users WHERE LOWER(email) = LOWER(?)", (email,))
    if existing_email and int(existing_email.get("is_verified", 1)) == 1:
        flash("An account with this email already exists. Please login.", "error")
        return render_template("login.html", mode="login", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)

    if not existing_email and db.query_one("SELECT user_id FROM users WHERE LOWER(username) = LOWER(?)", (username,)):
        flash("Username is already taken. Please choose another.", "error")
        return render_template("login.html", mode="signup", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)

    if registration_number:
        dup_reg = db.query_one(
            "SELECT user_id FROM users WHERE LOWER(registration_number) = LOWER(?) AND user_id != ?",
            (registration_number, existing_email["user_id"] if existing_email else -1),
        )
        if dup_reg:
            flash("This Registration Number is already registered.", "error")
            return render_template("login.html", mode="signup", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)

    pw_hash = generate_password_hash(password)
    if existing_email:
        db.execute_db(
            """
            UPDATE users
            SET username = ?, mobile = ?, full_name = ?, registration_number = ?, college_name = ?, batch_year = ?,
                password_hash = ?, role = ?, course_level = ?, branch = ?, semester = ?, target_job = ?, is_verified = 0
            WHERE user_id = ?
            """,
            (
                username,
                mobile,
                full_name,
                registration_number,
                college_name,
                batch_year,
                pw_hash,
                role,
                course_level,
                branch,
                semester,
                target_job,
                existing_email["user_id"],
            ),
        )
    else:
        db.execute_db(
            """
            INSERT INTO users
                (username, email, mobile, full_name, registration_number, college_name, batch_year,
                 password_hash, role, course_level, branch, semester, target_job, is_verified, interest_profile)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                username,
                email,
                mobile,
                full_name,
                registration_number,
                college_name,
                batch_year,
                pw_hash,
                role,
                course_level,
                branch,
                semester,
                target_job,
                "{}",
            ),
        )

    session["pending_verify_email"] = email
    mail_res = _create_and_send_otp(email, "signup")
    if mail_res.get("sent"):
        flash(f"A 6-digit verification OTP has been sent to {email}. Enter it below within 10 minutes.", "success")
    else:
        flash(f"Account created, but email sending failed ({mail_res.get('error')}). Please check SMTP settings.", "error")
    return redirect(url_for("verify_otp"))


@app.route("/verify-otp", methods=["GET", "POST"])
@safe_route
def verify_otp():
    pending_email = session.get("pending_verify_email", "")
    if not pending_email:
        flash("No pending signup verification. Please sign up or login.", "error")
        return redirect(url_for("login"))

    if request.method == "POST":
        otp_code = request.form.get("otp_code", "")
        ok, err = _verify_otp_record(pending_email, otp_code, "signup")
        if not ok:
            flash(err, "error")
            return render_template("login.html", mode="verify_otp", pending_email=pending_email, saved_materials=[], my_issues=[], top_tags=[], target_guide=None)

        db.execute_db("UPDATE users SET is_verified = 1 WHERE LOWER(email) = LOWER(?)", (pending_email,))
        user = db.query_one(
            """
            SELECT user_id, username, email, mobile, full_name, registration_number, college_name, batch_year,
                   role, course_level, branch, semester, target_job
            FROM users WHERE LOWER(email) = LOWER(?)
            """,
            (pending_email,),
        )
        session.pop("pending_verify_email", None)
        _set_user_session(user)
        flash(f"Email verified! Welcome to CodexLibra, {user['full_name']}.", "success")
        return redirect(url_for("home"))

    return render_template("login.html", mode="verify_otp", pending_email=pending_email, saved_materials=[], my_issues=[], top_tags=[], target_guide=None)


@app.route("/resend-otp", methods=["POST"])
@safe_route
def resend_otp():
    purpose = sanitize_text(request.form.get("purpose", "signup"), max_length=20)
    email = session.get("pending_verify_email") if purpose == "signup" else session.get("reset_email")
    if not email:
        flash("Session expired. Please start again.", "error")
        return redirect(url_for("login"))
    mail_res = _create_and_send_otp(email, "signup" if purpose == "signup" else "reset")
    if mail_res.get("sent"):
        flash(f"A new 6-digit OTP has been sent to {email}.", "success")
    else:
        flash(f"Failed to send OTP email: {mail_res.get('error')}", "error")
    return redirect(url_for("verify_otp" if purpose == "signup" else "reset_password"))


@app.route("/forgot-password", methods=["GET", "POST"])
@safe_route
def forgot_password():
    if request.method == "POST":
        email = sanitize_text(request.form.get("email", ""), max_length=150).lower()
        if not email or not EMAIL_RE.match(email):
            flash("Please enter a valid registered email address.", "error")
            return render_template("login.html", mode="forgot", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)

        user = db.query_one("SELECT user_id, email FROM users WHERE LOWER(email) = LOWER(?)", (email,))
        if not user:
            flash("No account found with that email address.", "error")
            return render_template("login.html", mode="forgot", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)

        session["reset_email"] = user["email"]
        mail_res = _create_and_send_otp(user["email"], "reset")
        if mail_res.get("sent"):
            flash(f"A 6-digit password reset OTP has been sent to {user['email']}.", "success")
        else:
            flash(f"Failed to send reset OTP email: {mail_res.get('error')}", "error")
        return redirect(url_for("reset_password"))

    return render_template("login.html", mode="forgot", saved_materials=[], my_issues=[], top_tags=[], target_guide=None)


@app.route("/reset-password", methods=["GET", "POST"])
@safe_route
def reset_password():
    reset_email = session.get("reset_email", "")
    if not reset_email:
        flash("Please enter your registered email first.", "error")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        otp_code = request.form.get("otp_code", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(new_password) < 6:
            flash("New password must be at least 6 characters.", "error")
            return render_template("login.html", mode="reset", reset_email=reset_email, saved_materials=[], my_issues=[], top_tags=[], target_guide=None)
        if new_password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("login.html", mode="reset", reset_email=reset_email, saved_materials=[], my_issues=[], top_tags=[], target_guide=None)

        ok, err = _verify_otp_record(reset_email, otp_code, "reset")
        if not ok:
            flash(err, "error")
            return render_template("login.html", mode="reset", reset_email=reset_email, saved_materials=[], my_issues=[], top_tags=[], target_guide=None)

        pw_hash = generate_password_hash(new_password)
        db.execute_db("UPDATE users SET password_hash = ?, is_verified = 1 WHERE LOWER(email) = LOWER(?)", (pw_hash, reset_email))
        session.pop("reset_email", None)
        flash("Password updated successfully! Please login with your new password.", "success")
        return redirect(url_for("login"))

    return render_template("login.html", mode="reset", reset_email=reset_email, saved_materials=[], my_issues=[], top_tags=[], target_guide=None)


@app.route("/api/smart-popup")
@safe_route
def api_smart_popup():
    cu = get_current_user()
    branch = _normalize_branch(request.args.get("branch") or (cu["branch"] if cu else "GEN"))
    course_level = _normalize_course_level(request.args.get("course_level") or (cu["course_level"] if cu else "BTech"))
    raw_alerts = seed_data.BRANCH_SARKARI_ALERTS.get(branch, seed_data.BRANCH_SARKARI_ALERTS["GEN"])
    alerts = [{"exam": exam, "tip": tip} for exam, tip in raw_alerts]

    should_auto_show = not bool(session.get("smart_popup_seen"))
    if should_auto_show:
        session["smart_popup_seen"] = True

    return jsonify(
        {
            "ok": True,
            "should_auto_show": should_auto_show,
            "branch": branch,
            "course_level": course_level,
            "job_alerts": alerts,
            "wellness_helplines": [
                {"name": "Tele-MANAS (Govt. Mental Health Helpline)", "number": "14416", "alt": "1800-891-4416", "note": "24/7 Free & Confidential"},
                {"name": "Kiran Helpline (Ministry of Social Justice)", "number": "1800-599-0019", "alt": "", "note": "24/7 Toll-Free Support"},
                {"name": "Student Emergency / National Helpline", "number": "112", "alt": "", "note": "Immediate Emergency Assistance"},
            ],
        }
    )


@app.route("/api/smart-popup/dismiss", methods=["POST"])
@safe_route
def api_smart_popup_dismiss():
    session["smart_popup_seen"] = True
    return jsonify({"ok": True})


@app.route("/logout", methods=["GET", "POST"])
@safe_route
def logout():
    session.clear()
    flash("You have been logged out securely.", "success")
    return redirect(url_for("login"))


def _get_masked_alias():
    if session.get("user_id"):
        prefix = "Anonymous_Admin" if session.get("role") == "admin" else "Anonymous_Student"
        return f"{prefix}_{session['user_id'] * 17 + 11}"
    if "guest_alias" not in session:
        session["guest_alias"] = f"Anonymous_Guest_{random.randint(100, 999)}"
    return session["guest_alias"]


@app.route("/chat")
@safe_route
def chat():
    selected_branch = sanitize_text(request.args.get("branch", "ALL"), max_length=20).upper() or "ALL"
    branches = db.query_all("SELECT code, name FROM branches ORDER BY branch_id")
    if selected_branch != "ALL":
        messages = db.query_all(
            "SELECT chat_id, masked_alias, branch_code, message, created_at FROM chat_history WHERE branch_code = ? ORDER BY chat_id ASC LIMIT 100",
            (selected_branch,),
        )
    else:
        messages = db.query_all(
            "SELECT chat_id, masked_alias, branch_code, message, created_at FROM chat_history ORDER BY chat_id ASC LIMIT 100"
        )
    return render_template(
        "chat.html",
        messages=messages,
        branches=branches,
        selected_branch=selected_branch,
        my_alias=_get_masked_alias(),
    )


@app.route("/api/chat", methods=["POST"])
@app.route("/chat/send", methods=["POST"])
@safe_route
def api_chat():
    data = request.get_json(silent=True) or request.form
    text = sanitize_text(data.get("message", ""), max_length=500)
    branch_code = sanitize_text(data.get("branch_code", "GEN"), max_length=20).upper() or "GEN"
    if not db.query_one("SELECT branch_id FROM branches WHERE code = ?", (branch_code,)):
        branch_code = "GEN"

    if not text:
        if _wants_json():
            return jsonify({"ok": False, "error": "Message cannot be empty."}), 400
        flash("Message cannot be empty.", "error")
        return redirect(url_for("chat"))

    alias = _get_masked_alias()
    user_id = session.get("user_id")
    now_ist = config.now_ist_display()
    user_msg_id = db.execute_db(
        "INSERT INTO chat_history (user_id, masked_alias, branch_code, message, created_at) VALUES (?, ?, ?, ?, ?)",
        (user_id, alias, branch_code, text, now_ist),
    )

    assistant_data = assistant.generate_study_reply(text, branch_code=branch_code, user=get_current_user())
    assistant_msg_id = db.execute_db(
        "INSERT INTO chat_history (user_id, masked_alias, branch_code, message, created_at) VALUES (?, ?, ?, ?, ?)",
        (user_id, "CodexLibra_AI", branch_code, assistant_data["reply"], now_ist),
    )

    if _wants_json() or request.path == "/api/chat":
        return jsonify(
            {
                "ok": True,
                "message_id": user_msg_id,
                "masked_alias": alias,
                "branch_code": branch_code,
                "message": text,
                "assistant_message": {
                    "message_id": assistant_msg_id,
                    "masked_alias": "CodexLibra_AI",
                    "branch_code": branch_code,
                    "reply": assistant_data["reply"],
                    "materials": assistant_data["materials"],
                    "books": assistant_data["books"],
                },
            }
        )
    return redirect(url_for("chat"))


@app.route("/branch-chat")
@safe_route
@login_required
def branch_chat():
    cu = get_current_user()
    is_admin = cu["role"] == "admin"
    branches = db.query_all("SELECT code, name FROM branches ORDER BY branch_id")
    selected_branch = _normalize_branch(request.args.get("branch"), default=cu["branch"]) if is_admin else cu["branch"]
    if is_admin and sanitize_text(request.args.get("branch", ""), max_length=10).upper() == "ALL":
        selected_branch = "ALL"

    messages = _fetch_branch_messages(cu, filter_branch=selected_branch)
    return render_template(
        "branch_chat.html",
        messages=messages,
        branches=branches,
        semesters=list(seed_data.VALID_SEMESTERS),
        selected_branch=selected_branch,
    )


def _fetch_branch_messages(cu, filter_branch="ALL"):
    """Strict SQL isolation: students ONLY see messages for their own branch or 'ALL'."""
    if cu["role"] == "admin":
        clean_filter = sanitize_text(filter_branch, max_length=20).upper()
        if clean_filter and clean_filter != "ALL":
            rows = db.query_all(
                """
                SELECT * FROM branch_messages
                WHERE target_branch = ? OR target_branch = 'ALL'
                ORDER BY is_pinned DESC, id DESC
                LIMIT 100
                """,
                (_normalize_branch(clean_filter),),
            )
        else:
            rows = db.query_all(
                """
                SELECT * FROM branch_messages
                ORDER BY is_pinned DESC, id DESC
                LIMIT 100
                """
            )
    else:
        student_branch = _normalize_branch(cu["branch"])
        rows = db.query_all(
            """
            SELECT * FROM branch_messages
            WHERE target_branch = ? OR target_branch = 'ALL'
            ORDER BY is_pinned DESC, id DESC
            LIMIT 100
            """,
            (student_branch,),
        )
    for row in rows:
        row["created_at"] = config.format_ist_timestamp(row.get("created_at"))
    return rows


@app.route("/api/branch-chat/messages")
@safe_route
@login_required
def api_branch_chat_messages():
    cu = get_current_user()
    req_branch = sanitize_text(request.args.get("branch", "ALL"), max_length=20).upper() or "ALL"
    messages = _fetch_branch_messages(cu, filter_branch=req_branch)
    return jsonify({"ok": True, "messages": messages, "viewer_branch": cu["branch"], "role": cu["role"]})


@app.route("/api/branch-chat/send", methods=["POST"])
@safe_route
@login_required
def api_branch_chat_send():
    cu = get_current_user()
    is_admin = cu["role"] == "admin"
    data = request.get_json(silent=True) or request.form

    message_text = sanitize_text(data.get("message_text", ""), max_length=1500, allow_newlines=True)
    raw_sem = sanitize_text(str(data.get("target_semester", "0")), max_length=10)
    sem_digits = "".join(c for c in raw_sem if c.isdigit())
    target_semester = int(sem_digits) if sem_digits and int(sem_digits) in range(1, 9) else 0

    attachment_url = ""
    attachment_title = ""
    is_pinned = 0

    if is_admin:
        raw_branch = sanitize_text(data.get("target_branch", "ALL"), max_length=20).upper()
        target_branch = "ALL" if raw_branch == "ALL" else _normalize_branch(raw_branch, default="ALL")
        is_pinned = 1 if str(data.get("is_pinned", "0")).lower() in ("1", "true", "on", "yes") else 0

        uploaded_pdf = request.files.get("pdf_file") if request.files else None
        if uploaded_pdf and uploaded_pdf.filename:
            saved_url, err = _save_uploaded_pdf(uploaded_pdf)
            if err:
                if _wants_json():
                    return jsonify({"ok": False, "error": err}), 400
                flash(err, "error")
                return redirect(url_for("branch_chat"))
            attachment_url = saved_url
            attachment_title = sanitize_text(
                data.get("attachment_title") or uploaded_pdf.filename,
                max_length=150,
            ) or "Attached Study PDF"
        else:
            raw_att_url = sanitize_text(data.get("attachment_url", ""), max_length=500)
            if raw_att_url:
                safe_att = sanitize_url(raw_att_url)
                if not safe_att and not raw_att_url.startswith("/learning"):
                    if _wants_json():
                        return jsonify({"ok": False, "error": "Invalid attachment URL."}), 400
                    flash("Invalid attachment URL.", "error")
                    return redirect(url_for("branch_chat"))
                attachment_url = raw_att_url if raw_att_url.startswith("/learning") else safe_att
                attachment_title = sanitize_text(data.get("attachment_title", "Open Attachment"), max_length=150)
    else:
        # Strict student isolation: students can ONLY post to their own branch
        target_branch = _normalize_branch(cu["branch"])
        if target_semester == 0:
            s_digits = "".join(c for c in str(cu.get("semester", "0")) if c.isdigit())
            target_semester = int(s_digits) if s_digits and int(s_digits) in range(1, 9) else 0

    if not message_text and not attachment_url:
        if _wants_json():
            return jsonify({"ok": False, "error": "Please enter a message or attach a PDF."}), 400
        flash("Please enter a message or attach a PDF.", "error")
        return redirect(url_for("branch_chat"))

    if not message_text and attachment_url:
        message_text = f"Shared document: {attachment_title}"

    sender_name = cu.get("full_name") or cu.get("username") or "Student"
    sender_reg_no = cu.get("registration_number") or ("ADMIN" if is_admin else "")
    now_ist = config.now_ist_display()
    msg_id = db.execute_db(
        """
        INSERT INTO branch_messages
            (sender_id, sender_name, sender_role, sender_reg_no, target_branch, target_semester,
             message_text, attachment_url, attachment_title, is_pinned, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            cu["user_id"],
            sender_name,
            cu["role"],
            sender_reg_no,
            target_branch,
            target_semester,
            message_text,
            attachment_url,
            attachment_title,
            is_pinned,
            now_ist,
        ),
    )
    created = db.query_one("SELECT * FROM branch_messages WHERE id = ?", (msg_id,))
    if created:
        created["created_at"] = config.format_ist_timestamp(created.get("created_at"))
    if _wants_json():
        return jsonify({"ok": True, "message": created})
    flash("Message posted to Branch Chat.", "success")
    return redirect(url_for("branch_chat"))


@app.route("/api/branch-chat/<int:msg_id>/pin", methods=["POST"])
@safe_route
@admin_required
def api_branch_chat_pin(msg_id):
    row = db.query_one("SELECT id, is_pinned FROM branch_messages WHERE id = ?", (msg_id,))
    if not row:
        return jsonify({"ok": False, "error": "Message not found."}), 404
    new_pin = 0 if int(row["is_pinned"] or 0) == 1 else 1
    db.execute_db("UPDATE branch_messages SET is_pinned = ? WHERE id = ?", (new_pin, msg_id))
    return jsonify({"ok": True, "id": msg_id, "is_pinned": new_pin})


@app.route("/api/branch-chat/<int:msg_id>/edit", methods=["POST"])
@safe_route
@admin_required
def api_branch_chat_edit(msg_id):
    row = db.query_one("SELECT * FROM branch_messages WHERE id = ?", (msg_id,))
    if not row:
        return jsonify({"ok": False, "error": "Message not found."}), 404
    data = request.get_json(silent=True) or request.form
    new_text = sanitize_text(data.get("message_text", row["message_text"]), max_length=1500, allow_newlines=True)
    if not new_text:
        return jsonify({"ok": False, "error": "Message text cannot be empty."}), 400
    raw_branch = sanitize_text(data.get("target_branch", row["target_branch"]), max_length=20).upper()
    new_branch = "ALL" if raw_branch == "ALL" else _normalize_branch(raw_branch, default=row["target_branch"])
    raw_sem = sanitize_text(str(data.get("target_semester", row["target_semester"])), max_length=10)
    sem_digits = "".join(c for c in raw_sem if c.isdigit())
    new_sem = int(sem_digits) if sem_digits and int(sem_digits) in range(1, 9) else 0
    db.execute_db(
        "UPDATE branch_messages SET message_text = ?, target_branch = ?, target_semester = ? WHERE id = ?",
        (new_text, new_branch, new_sem, msg_id),
    )
    updated = db.query_one("SELECT * FROM branch_messages WHERE id = ?", (msg_id,))
    if updated:
        updated["created_at"] = config.format_ist_timestamp(updated.get("created_at"))
    return jsonify({"ok": True, "message": updated})


@app.route("/api/branch-chat/<int:msg_id>/delete", methods=["POST", "DELETE"])
@safe_route
@admin_required
def api_branch_chat_delete(msg_id):
    row = db.query_one("SELECT id, attachment_url FROM branch_messages WHERE id = ?", (msg_id,))
    if not row:
        return jsonify({"ok": False, "error": "Message not found."}), 404
    db.execute_db("DELETE FROM branch_messages WHERE id = ?", (msg_id,))
    _remove_local_upload(row.get("attachment_url"))
    return jsonify({"ok": True, "deleted_id": msg_id})


def _get_git_status_summary():
    """Return recent git commits and working-tree status cleanly without shell=True."""
    try:
        log_proc = subprocess.run(
            ["git", "log", "-n", "5", "--pretty=format:%h|%an|%ad|%s", "--date=short"],
            cwd=config.BASE_DIR,
            capture_output=True,
            text=True,
            timeout=5,
        )
        status_proc = subprocess.run(
            ["git", "status", "--short"],
            cwd=config.BASE_DIR,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if log_proc.returncode != 0:
            return {"initialized": False, "commits": [], "dirty_count": 0, "status_text": log_proc.stderr.strip() or "Git repository not initialized."}
        commits = []
        for line in log_proc.stdout.strip().splitlines():
            parts = line.split("|", 3)
            if len(parts) == 4:
                commits.append({"hash": parts[0], "author": parts[1], "date": parts[2], "message": parts[3]})
        dirty_lines = [ln for ln in status_proc.stdout.splitlines() if ln.strip()]
        return {
            "initialized": True,
            "commits": commits,
            "dirty_count": len(dirty_lines),
            "status_text": "\n".join(dirty_lines[:20]),
        }
    except Exception as exc:
        return {"initialized": False, "commits": [], "dirty_count": 0, "status_text": str(exc)}


def _collect_admin_analytics(branch_filter="ALL"):
    """Build real-time KPI & Chart.js analytics from SQLite/MySQL tables."""
    clean_branch = sanitize_text(branch_filter, max_length=20).upper() or "ALL"
    has_branch = clean_branch != "ALL" and clean_branch in seed_data.VALID_BRANCHES

    # 1. Branch-wise Students & Resources breakdown
    branch_rows = db.query_all("SELECT code, name FROM branches ORDER BY branch_id")
    stu_counts = {
        r["branch"]: r["cnt"]
        for r in db.query_all("SELECT branch, COUNT(*) AS cnt FROM users WHERE role = 'student' GROUP BY branch")
    }
    res_counts = {
        r["branch"]: r
        for r in db.query_all(
            "SELECT branch, COUNT(*) AS cnt, COALESCE(SUM(views), 0) AS total_views, COALESCE(SUM(likes), 0) AS total_likes FROM resources GROUP BY branch"
        )
    }
    branch_breakdown = []
    for b in branch_rows:
        code = b["code"]
        r_info = res_counts.get(code, {})
        branch_breakdown.append(
            {
                "branch": code,
                "students": int(stu_counts.get(code, 0)),
                "resources": int(r_info.get("cnt", 0)),
                "views": int(r_info.get("total_views", 0)),
                "likes": int(r_info.get("total_likes", 0)),
            }
        )

    # 2. Daily Traffic & Activity (last 7 IST days + activity breakdown)
    today_ist = config.now_ist().date()
    day_labels = [(today_ist - timedelta(days=offset)).strftime("%d %b") for offset in range(6, -1, -1)]
    day_map = {lbl: 0 for lbl in day_labels}
    activity_rows = db.query_all("SELECT timestamp, action_type FROM user_activity ORDER BY id DESC LIMIT 1000")
    for act in activity_rows:
        ts_str = config.format_ist_timestamp(act.get("timestamp"))
        for lbl in day_labels:
            if ts_str.startswith(lbl):
                day_map[lbl] += 1
                break

    # 3. Top Trending Subjects / Resources (optionally filtered by branch)
    if has_branch:
        top_resources = db.query_all(
            "SELECT id, title, branch, type, views, likes FROM resources WHERE branch = ? ORDER BY (views + likes * 3) DESC LIMIT 8",
            (clean_branch,),
        )
    else:
        top_resources = db.query_all(
            "SELECT id, title, branch, type, views, likes FROM resources ORDER BY (views + likes * 3) DESC LIMIT 8"
        )

    # 4. Book Issue Stats
    issue_counts = {r["status"]: int(r["cnt"]) for r in db.query_all("SELECT status, COUNT(*) AS cnt FROM issued_books GROUP BY status")}
    total_stock = int((db.query_one("SELECT COALESCE(SUM(available_copies), 0) AS s FROM books") or {}).get("s", 0))
    issue_stats = {
        "pending": issue_counts.get("pending", 0),
        "approved": issue_counts.get("approved", 0),
        "returned": issue_counts.get("returned", 0),
        "rejected": issue_counts.get("rejected", 0),
        "total_stock": total_stock,
    }

    total_students = int((db.query_one("SELECT COUNT(*) AS cnt FROM users WHERE role = 'student'") or {}).get("cnt", 0))
    total_resources = int((db.query_one("SELECT COUNT(*) AS cnt FROM resources") or {}).get("cnt", 0))
    total_views = sum(item["views"] for item in branch_breakdown)
    total_chats = int((db.query_one("SELECT COUNT(*) AS cnt FROM chat_history") or {}).get("cnt", 0))

    return {
        "branch_filter": clean_branch if has_branch else "ALL",
        "kpi": {
            "total_students": total_students,
            "total_resources": total_resources,
            "total_views": total_views,
            "pending_issues": issue_stats["pending"],
            "total_chats": total_chats,
        },
        "daily_traffic": {
            "labels": day_labels,
            "events": [day_map[lbl] for lbl in day_labels],
            "views_by_branch": [b["views"] for b in branch_breakdown],
        },
        "branch_breakdown": branch_breakdown,
        "trending_subjects": [
            {
                "id": r["id"],
                "title": r["title"][:34] + ("..." if len(r["title"]) > 34 else ""),
                "full_title": r["title"],
                "branch": r["branch"],
                "type": r["type"],
                "views": int(r["views"] or 0),
                "likes": int(r["likes"] or 0),
            }
            for r in top_resources
        ],
        "issue_stats": issue_stats,
    }


def _csv_safe(val):
    s = str(val if val is not None else "")
    if s and s[0] in ("=", "+", "-", "@"):
        return "'" + s
    return s


@app.route("/admin")
@safe_route
@admin_required
def admin():
    books = db.query_all("SELECT book_id, title, author, subject, available_copies FROM books ORDER BY book_id DESC")
    issues = db.query_all(
        """
        SELECT ib.issue_id, ib.book_id, ib.resource_id, ib.user_id, ib.status, ib.requested_at, ib.issued_at, ib.returned_at,
               u.username, u.full_name, u.registration_number, u.college_name, b.title AS book_title, b.available_copies
        FROM issued_books ib
        JOIN users u ON u.user_id = ib.user_id
        JOIN books b ON b.book_id = ib.book_id
        ORDER BY ib.issue_id DESC
        """
    )
    branches = db.query_all("SELECT branch_id, code, name FROM branches ORDER BY branch_id")
    resources = db.query_all("SELECT * FROM resources ORDER BY id DESC")
    students = db.query_all(
        """
        SELECT user_id, username, email, mobile, full_name, registration_number, college_name,
               course_level, branch, semester, batch_year, target_job, role, is_verified, is_active, created_at
        FROM users
        ORDER BY CASE WHEN role = 'admin' THEN 0 ELSE 1 END, user_id DESC
        """
    )
    chat_logs = db.query_all(
        "SELECT chat_id, user_id, masked_alias, branch_code, message, created_at FROM chat_history ORDER BY chat_id DESC LIMIT 100"
    )
    analytics = _collect_admin_analytics("ALL")
    git_info = _get_git_status_summary()
    return render_template(
        "admin.html",
        books=books,
        issues=issues,
        branches=branches,
        resources=resources,
        students=students,
        chat_logs=chat_logs,
        analytics=analytics,
        git_info=git_info,
        semesters=list(seed_data.VALID_SEMESTERS),
        resource_types=list(seed_data.VALID_RESOURCE_TYPES),
        difficulties=list(seed_data.VALID_DIFFICULTIES),
    )


@app.route("/admin/api/analytics")
@safe_route
@admin_required
def admin_api_analytics():
    branch = sanitize_text(request.args.get("branch", "ALL"), max_length=20).upper() or "ALL"
    return jsonify({"ok": True, **_collect_admin_analytics(branch)})


@app.route("/admin/analytics/export.csv")
@safe_route
@admin_required
def admin_export_analytics_csv():
    branch = sanitize_text(request.args.get("branch", "ALL"), max_length=20).upper() or "ALL"
    data = _collect_admin_analytics(branch)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Section", "Branch/Item", "Type/Metric", "Students/Views", "Resources/Likes", "Extra"])
    for b in data["branch_breakdown"]:
        writer.writerow([_csv_safe("Branch Summary"), _csv_safe(b["branch"]), _csv_safe("Views: " + str(b["views"])), b["students"], b["resources"], _csv_safe("Likes: " + str(b["likes"]))])
    for item in data["trending_subjects"]:
        writer.writerow([_csv_safe("Top Resource"), _csv_safe(item["full_title"]), _csv_safe(item["branch"] + " / " + item["type"]), item["views"], item["likes"], ""])
    ist = data["issue_stats"]
    writer.writerow([_csv_safe("Book Issues"), _csv_safe("Pending/Approved/Returned/Rejected"), _csv_safe(f"{ist['pending']}/{ist['approved']}/{ist['returned']}/{ist['rejected']}"), ist["total_stock"], "", ""])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": 'attachment; filename="codexlibra_analytics.csv"'},
    )


@app.route("/admin/api/students")
@safe_route
@admin_required
def admin_api_students():
    q = sanitize_text(request.args.get("q", ""), max_length=120)
    branch = sanitize_text(request.args.get("branch", "ALL"), max_length=20).upper()
    course_level = sanitize_text(request.args.get("course_level", "ALL"), max_length=20)
    semester = sanitize_text(request.args.get("semester", "ALL"), max_length=10)
    status = sanitize_text(request.args.get("status", "ALL"), max_length=20).lower()

    clauses = []
    params = []
    if q:
        like_q = f"%{q}%"
        clauses.append("(LOWER(full_name) LIKE LOWER(?) OR LOWER(email) LIKE LOWER(?) OR LOWER(username) LIKE LOWER(?) OR LOWER(registration_number) LIKE LOWER(?) OR LOWER(college_name) LIKE LOWER(?))")
        params.extend([like_q, like_q, like_q, like_q, like_q])
    if branch and branch != "ALL":
        clauses.append("branch = ?")
        params.append(_normalize_branch(branch))
    if course_level and course_level != "ALL":
        clauses.append("course_level = ?")
        params.append(_normalize_course_level(course_level))
    if semester and semester != "ALL":
        clauses.append("semester = ?")
        params.append(_normalize_semester(semester))
    if status == "active":
        clauses.append("is_active = 1")
    elif status == "blocked":
        clauses.append("is_active = 0")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = db.query_all(
        f"""
        SELECT user_id, username, email, mobile, full_name, registration_number, college_name,
               course_level, branch, semester, batch_year, target_job, role, is_verified, is_active, created_at
        FROM users
        {where_sql}
        ORDER BY CASE WHEN role = 'admin' THEN 0 ELSE 1 END, user_id DESC
        """,
        tuple(params),
    )
    return jsonify({"ok": True, "count": len(rows), "students": rows})


@app.route("/admin/students/<int:user_id>/edit", methods=["POST"])
@safe_route
@admin_required
def admin_edit_student(user_id):
    target = db.query_one("SELECT user_id, username, role, branch FROM users WHERE user_id = ?", (user_id,))
    if not target:
        if _wants_json():
            return jsonify({"ok": False, "error": "User not found."}), 404
        flash("User not found.", "error")
        return redirect(url_for("admin"))

    data = request.get_json(silent=True) or request.form
    full_name = sanitize_text(data.get("full_name", ""), max_length=120)
    branch = _normalize_branch(data.get("branch", target["branch"]))
    course_level = _normalize_course_level(data.get("course_level", "BTech"))
    semester = _normalize_semester(data.get("semester", "1"))
    raw_role = sanitize_text(data.get("role", target["role"]), max_length=20).lower()
    role = raw_role if raw_role in ("student", "admin") else target["role"]
    registration_number = sanitize_text(data.get("registration_number", ""), max_length=60).upper()
    college_name = sanitize_text(data.get("college_name", ""), max_length=180)
    batch_year = sanitize_text(data.get("batch_year", ""), max_length=30)
    target_job = _normalize_target_job(data.get("target_job", ""), branch)

    if user_id == session.get("user_id") and role != "admin":
        msg = "You cannot demote your own active Admin account."
        if _wants_json():
            return jsonify({"ok": False, "error": msg}), 400
        flash(msg, "error")
        return redirect(url_for("admin"))

    if not full_name:
        if _wants_json():
            return jsonify({"ok": False, "error": "Full name is required."}), 400
        flash("Full name is required.", "error")
        return redirect(url_for("admin"))

    if registration_number:
        dup = db.query_one(
            "SELECT user_id FROM users WHERE LOWER(registration_number) = LOWER(?) AND user_id != ?",
            (registration_number, user_id),
        )
        if dup:
            msg = "Registration number already belongs to another user."
            if _wants_json():
                return jsonify({"ok": False, "error": msg}), 400
            flash(msg, "error")
            return redirect(url_for("admin"))

    db.execute_db(
        """
        UPDATE users
        SET full_name = ?, registration_number = ?, college_name = ?, batch_year = ?,
            course_level = ?, branch = ?, semester = ?, target_job = ?, role = ?
        WHERE user_id = ?
        """,
        (full_name, registration_number, college_name, batch_year, course_level, branch, semester, target_job, role, user_id),
    )
    if _wants_json():
        return jsonify({"ok": True, "message": f"Updated user '{full_name}'."})
    flash(f"Updated account '{full_name}' ({role} • {branch}).", "success")
    return redirect(url_for("admin"))


@app.route("/admin/students/<int:user_id>/toggle-status", methods=["POST"])
@safe_route
@admin_required
def admin_toggle_student_status(user_id):
    if user_id == session.get("user_id"):
        return jsonify({"ok": False, "error": "You cannot block your own active Admin session."}), 400
    target = db.query_one("SELECT user_id, full_name, is_active FROM users WHERE user_id = ?", (user_id,))
    if not target:
        return jsonify({"ok": False, "error": "User not found."}), 404
    new_active = 0 if int(target.get("is_active", 1)) == 1 else 1
    db.execute_db("UPDATE users SET is_active = ? WHERE user_id = ?", (new_active, user_id))
    return jsonify({"ok": True, "user_id": user_id, "is_active": new_active, "status_label": "Active" if new_active else "Blocked"})


@app.route("/admin/students/<int:user_id>/delete", methods=["POST", "DELETE"])
@safe_route
@admin_required
def admin_delete_student(user_id):
    if user_id == session.get("user_id"):
        if _wants_json():
            return jsonify({"ok": False, "error": "Cannot delete your own logged-in Admin account."}), 400
        flash("Cannot delete your own Admin account.", "error")
        return redirect(url_for("admin"))
    target = db.query_one("SELECT user_id, full_name FROM users WHERE user_id = ?", (user_id,))
    if not target:
        if _wants_json():
            return jsonify({"ok": False, "error": "User not found."}), 404
        flash("User not found.", "error")
        return redirect(url_for("admin"))
    db.execute_db("DELETE FROM users WHERE user_id = ?", (user_id,))
    if _wants_json():
        return jsonify({"ok": True, "deleted_id": user_id, "message": f"Deleted '{target['full_name']}'."})
    flash(f"Removed user '{target['full_name']}'.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/books/<int:book_id>/stock", methods=["POST"])
@safe_route
@admin_required
def admin_update_book_stock(book_id):
    book = db.query_one("SELECT book_id, title FROM books WHERE book_id = ?", (book_id,))
    if not book:
        if _wants_json():
            return jsonify({"ok": False, "error": "Book not found."}), 404
        flash("Book not found.", "error")
        return redirect(url_for("admin"))
    data = request.get_json(silent=True) or request.form
    try:
        stock_val = int(data.get("available_copies", -1))
    except (ValueError, TypeError):
        stock_val = -1
    if stock_val < 0:
        if _wants_json():
            return jsonify({"ok": False, "error": "Stock must be 0 or greater."}), 400
        flash("Invalid stock value.", "error")
        return redirect(url_for("admin"))
    db.execute_db("UPDATE books SET available_copies = ? WHERE book_id = ?", (stock_val, book_id))
    db.execute_db("UPDATE resources SET stock_count = ? WHERE url = ? AND type = 'Book'", (stock_val, f"/books/{book_id}"))
    if _wants_json():
        return jsonify({"ok": True, "book_id": book_id, "available_copies": stock_val})
    flash(f"Updated stock for '{book['title']}' to {stock_val}.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/chats/<int:chat_id>/delete", methods=["POST", "DELETE"])
@safe_route
@admin_required
def admin_delete_chat_log(chat_id):
    row = db.query_one("SELECT chat_id FROM chat_history WHERE chat_id = ?", (chat_id,))
    if not row:
        if _wants_json():
            return jsonify({"ok": False, "error": "Chat message not found."}), 404
        flash("Chat message not found.", "error")
        return redirect(url_for("admin"))
    db.execute_db("DELETE FROM chat_history WHERE chat_id = ?", (chat_id,))
    if _wants_json():
        return jsonify({"ok": True, "deleted_id": chat_id})
    flash(f"Deleted AI chat message #{chat_id}.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/system/git-log")
@safe_route
@admin_required
def admin_git_log():
    return jsonify({"ok": True, **_get_git_status_summary()})


@app.route("/admin/system/git-snapshot", methods=["POST"])
@safe_route
@admin_required
def admin_git_snapshot():
    data = request.get_json(silent=True) or request.form
    raw_msg = sanitize_text(data.get("commit_message", ""), max_length=120)
    commit_msg = raw_msg or f"CodexLibra System Snapshot ({config.now_ist_display()})"

    git_dir = os.path.join(config.BASE_DIR, ".git")
    if not os.path.isdir(git_dir):
        subprocess.run(["git", "init"], cwd=config.BASE_DIR, capture_output=True, text=True, timeout=5)

    add_proc = subprocess.run(["git", "add", "-A"], cwd=config.BASE_DIR, capture_output=True, text=True, timeout=10)
    if add_proc.returncode != 0:
        return jsonify({"ok": False, "error": add_proc.stderr.strip() or "git add failed."}), 500

    status_proc = subprocess.run(["git", "status", "--porcelain"], cwd=config.BASE_DIR, capture_output=True, text=True, timeout=5)
    if not status_proc.stdout.strip():
        return jsonify({"ok": True, "committed": False, "message": "Working tree clean — no pending file changes to snapshot.", **_get_git_status_summary()})

    commit_proc = subprocess.run(
        ["git", "commit", "-m", commit_msg],
        cwd=config.BASE_DIR,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if commit_proc.returncode != 0:
        err = commit_proc.stderr.strip() or commit_proc.stdout.strip() or "git commit failed."
        return jsonify({"ok": False, "error": err}), 400

    return jsonify({"ok": True, "committed": True, "message": f"Snapshot saved: {commit_msg}", **_get_git_status_summary()})


@app.route("/admin/system/backup")
@safe_route
@admin_required
def admin_download_db_backup():
    fd, tmp_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        src = sqlite3.connect(config.SQLITE_DB_PATH, timeout=30)
        dst = sqlite3.connect(tmp_path)
        src.backup(dst)
        dst.close()
        src.close()
        with open(tmp_path, "rb") as fh:
            payload = fh.read()
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

    stamp = config.now_ist().strftime("%Y%m%d_%H%M_IST")
    return Response(
        payload,
        mimetype="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="codexlibra_backup_{stamp}.db"'},
    )


@app.route("/admin/system/restore", methods=["POST"])
@safe_route
@admin_required
def admin_restore_db_backup():
    db_file = request.files.get("db_file")
    if not db_file or not db_file.filename:
        if _wants_json():
            return jsonify({"ok": False, "error": "Please select a .db backup file."}), 400
        flash("Please select a .db backup file.", "error")
        return redirect(url_for("admin"))

    safe_name = secure_filename(db_file.filename)
    if not safe_name.lower().endswith(".db"):
        if _wants_json():
            return jsonify({"ok": False, "error": "Only valid .db SQLite backup files are allowed."}), 400
        flash("Only .db files are allowed.", "error")
        return redirect(url_for("admin"))

    header = db_file.stream.read(16)
    db_file.stream.seek(0)
    if header != b"SQLite format 3\x00":
        if _wants_json():
            return jsonify({"ok": False, "error": "Invalid SQLite database header."}), 400
        flash("Invalid SQLite database file.", "error")
        return redirect(url_for("admin"))

    fd, tmp_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        db_file.save(tmp_path)
        chk = sqlite3.connect(tmp_path)
        tables = {r[0] for r in chk.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "users" not in tables or "resources" not in tables:
            chk.close()
            if _wants_json():
                return jsonify({"ok": False, "error": "Uploaded .db does not contain CodexLibra schema (users/resources)."}), 400
            flash("Invalid CodexLibra database backup schema.", "error")
            return redirect(url_for("admin"))

        target_conn = sqlite3.connect(config.SQLITE_DB_PATH, timeout=30)
        chk.backup(target_conn)
        target_conn.close()
        chk.close()
        db.init_db()
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

    if _wants_json():
        return jsonify({"ok": True, "message": "Database restored & verified successfully!"})
    flash("Database restored and migrated safely!", "success")
    return redirect(url_for("admin"))


@app.route("/admin/books/add", methods=["POST"])
@safe_route
@admin_required
def admin_add_book():
    title = sanitize_text(request.form.get("title", ""), max_length=200)
    author = sanitize_text(request.form.get("author", ""), max_length=150)
    subject = sanitize_text(request.form.get("subject", ""), max_length=100)
    copies = request.form.get("available_copies", type=int)
    preview_text = sanitize_text(request.form.get("preview_text", ""), max_length=4000, allow_newlines=True)

    if not title or not author or not subject or copies is None or copies < 0:
        if _wants_json():
            return jsonify({"ok": False, "error": "Invalid book details."}), 400
        flash("Please provide valid book title, author, subject, and copy count.", "error")
        return redirect(url_for("admin"))

    if not preview_text:
        preview_text = f"Preview of '{title}' by {author} ({subject})."

    book_id = db.execute_db(
        "INSERT INTO books (title, author, subject, available_copies, preview_text) VALUES (?, ?, ?, ?, ?)",
        (title, author, subject, copies, preview_text),
    )
    # Mirror in unified resources table so it appears in CodexLibra adaptive feed
    db.execute_db(
        """
        INSERT INTO resources
            (title, description, type, course_level, branch, semester, difficulty, tags, source_platform, author_or_faculty, url, stock_count, uploaded_by)
        VALUES (?, ?, 'Book', 'BTech', 'GEN', 0, 'Beginner', ?, 'CodexLibra Physical Shelf', ?, ?, ?, ?)
        """,
        (title, preview_text, f"{subject.lower()}, book", author, f"/books/{book_id}", copies, session["user_id"]),
    )
    if _wants_json():
        return jsonify({"ok": True, "book_id": book_id, "message": f"Book '{title}' added."})
    flash(f"Book '{title}' added to catalogue.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/books/<int:book_id>/delete", methods=["POST", "DELETE"])
@safe_route
@admin_required
def admin_delete_book(book_id):
    book = db.query_one("SELECT book_id, title FROM books WHERE book_id = ?", (book_id,))
    if not book:
        if _wants_json():
            return jsonify({"ok": False, "error": "Book not found."}), 404
        flash("Book not found.", "error")
        return redirect(url_for("admin"))

    db.execute_db("DELETE FROM books WHERE book_id = ?", (book_id,))
    db.execute_db("DELETE FROM resources WHERE url = ? AND type = 'Book'", (f"/books/{book_id}",))
    if _wants_json():
        return jsonify({"ok": True, "message": f"Book '{book['title']}' deleted."})
    flash(f"Book '{book['title']}' removed from catalogue.", "success")
    return redirect(url_for("admin"))


def _map_legacy_type(raw_type):
    legacy = {
        "PDF_Book": "E-Book",
        "Lecture_Video": "Video",
        "GATE_PYQ": "PYQ",
        "Handwritten_Notes": "Notes",
    }
    return legacy.get(raw_type, raw_type)


@app.route("/admin/resources/add", methods=["POST"])
@app.route("/admin/materials/add", methods=["POST"])
@safe_route
@admin_required
def admin_add_resource():
    title = sanitize_text(request.form.get("title", ""), max_length=255)
    r_type = _map_legacy_type(sanitize_text(request.form.get("type") or request.form.get("material_type", "E-Book"), max_length=30))
    course_level = _normalize_course_level(request.form.get("course_level") or request.form.get("level", "BTech"))
    branch = _normalize_branch(request.form.get("branch", "CSE"))
    raw_sem = request.form.get("semester", "0")
    sem_digits = "".join(c for c in str(raw_sem) if c.isdigit())
    semester = int(sem_digits) if sem_digits and int(sem_digits) in range(1, 9) else 0
    difficulty = sanitize_text(request.form.get("difficulty", "Beginner"), max_length=20)
    tags = sanitize_text(request.form.get("tags", ""), max_length=300)
    source_platform = sanitize_text(request.form.get("source_platform", "CodexLibra"), max_length=100)
    author_or_faculty = sanitize_text(request.form.get("author_or_faculty", ""), max_length=150)
    description = sanitize_text(
        request.form.get("description") or request.form.get("summary_notes", ""),
        max_length=4000,
        allow_newlines=True,
    )
    full_content = sanitize_text(
        request.form.get("full_content", ""),
        max_length=12000,
        allow_newlines=True,
    )
    stock_count = request.form.get("stock_count", type=int) or 0

    uploaded_pdf = request.files.get("pdf_file")
    if uploaded_pdf and uploaded_pdf.filename:
        saved_url, err = _save_uploaded_pdf(uploaded_pdf)
        if err:
            if _wants_json():
                return jsonify({"ok": False, "error": err}), 400
            flash(err, "error")
            return redirect(url_for("admin"))
        url = saved_url
        if source_platform == "CodexLibra":
            source_platform = "CodexLibra PDF"
    else:
        url = sanitize_url(request.form.get("url") or request.form.get("resource_url", ""))

    if difficulty not in seed_data.VALID_DIFFICULTIES:
        difficulty = "Beginner"
    if not tags:
        tags = f"{branch.lower()}, {course_level.lower()}, {r_type.lower()}"

    if not title or r_type not in seed_data.VALID_RESOURCE_TYPES or not description or not url or stock_count < 0:
        if uploaded_pdf and uploaded_pdf.filename and url:
            _remove_local_upload(url)
        if _wants_json():
            return jsonify({"ok": False, "error": "Invalid resource fields, PDF, or URL."}), 400
        flash("Please provide valid resource details and a PDF upload or http(s) URL.", "error")
        return redirect(url_for("admin"))

    if not full_content:
        full_content = seed_data.build_detailed_full_content(
            {
                "title": title,
                "branch": branch,
                "semester": semester,
                "course_level": course_level,
                "author_or_faculty": author_or_faculty,
                "source_platform": source_platform,
                "tags": tags,
                "description": description,
            }
        )

    resource_id = db.execute_db(
        """
        INSERT INTO resources
            (title, description, type, course_level, branch, semester, difficulty,
             tags, source_platform, author_or_faculty, url, stock_count, full_content, uploaded_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (title, description, r_type, course_level, branch, semester, difficulty, tags, source_platform, author_or_faculty, url, stock_count, full_content, session["user_id"]),
    )
    if _wants_json():
        return jsonify({"ok": True, "resource_id": resource_id, "material_id": resource_id, "url": url, "resource_url": url, "message": f"Added '{title}'."})
    flash(f"Resource '{title}' added to CodexLibra.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/resources/<int:resource_id>/edit", methods=["POST"])
@app.route("/admin/materials/<int:resource_id>/edit", methods=["POST"])
@safe_route
@admin_required
def admin_edit_resource(resource_id):
    existing = db.query_one("SELECT * FROM resources WHERE id = ?", (resource_id,))
    if not existing:
        if _wants_json():
            return jsonify({"ok": False, "error": "Resource not found."}), 404
        flash("Resource not found.", "error")
        return redirect(url_for("admin"))

    title = sanitize_text(request.form.get("title", ""), max_length=255)
    r_type = _map_legacy_type(sanitize_text(request.form.get("type") or request.form.get("material_type", existing["type"]), max_length=30))
    course_level = _normalize_course_level(request.form.get("course_level") or request.form.get("level", existing["course_level"]))
    branch = _normalize_branch(request.form.get("branch", existing["branch"]))
    raw_sem = request.form.get("semester", str(existing["semester"]))
    sem_digits = "".join(c for c in str(raw_sem) if c.isdigit())
    semester = int(sem_digits) if sem_digits and int(sem_digits) in range(1, 9) else 0
    difficulty = sanitize_text(request.form.get("difficulty", existing["difficulty"]), max_length=20)
    tags = sanitize_text(request.form.get("tags", existing["tags"]), max_length=300)
    source_platform = sanitize_text(request.form.get("source_platform", existing["source_platform"]), max_length=100)
    author_or_faculty = sanitize_text(request.form.get("author_or_faculty", existing["author_or_faculty"]), max_length=150)
    description = sanitize_text(
        request.form.get("description") or request.form.get("summary_notes", ""),
        max_length=4000,
        allow_newlines=True,
    )
    full_content = sanitize_text(
        request.form.get("full_content", existing.get("full_content", "")),
        max_length=12000,
        allow_newlines=True,
    )
    stock_count = request.form.get("stock_count", type=int)
    if stock_count is None:
        stock_count = int(existing["stock_count"] or 0)

    uploaded_pdf = request.files.get("pdf_file")
    new_pdf_url = None
    if uploaded_pdf and uploaded_pdf.filename:
        new_pdf_url, err = _save_uploaded_pdf(uploaded_pdf)
        if err:
            if _wants_json():
                return jsonify({"ok": False, "error": err}), 400
            flash(err, "error")
            return redirect(url_for("admin"))
        url = new_pdf_url
    else:
        url = sanitize_url(request.form.get("url") or request.form.get("resource_url", "")) or existing["url"]

    if difficulty not in seed_data.VALID_DIFFICULTIES:
        difficulty = existing["difficulty"]

    if not title or r_type not in seed_data.VALID_RESOURCE_TYPES or not description or not url or stock_count < 0:
        if new_pdf_url:
            _remove_local_upload(new_pdf_url)
        if _wants_json():
            return jsonify({"ok": False, "error": "Invalid fields while updating resource."}), 400
        flash("Please provide valid fields to update the resource.", "error")
        return redirect(url_for("admin"))

    if url != existing["url"]:
        _remove_local_upload(existing["url"])

    db.execute_db(
        """
        UPDATE resources
        SET title = ?, description = ?, type = ?, course_level = ?, branch = ?, semester = ?,
            difficulty = ?, tags = ?, source_platform = ?, author_or_faculty = ?, url = ?, stock_count = ?, full_content = ?
        WHERE id = ?
        """,
        (title, description, r_type, course_level, branch, semester, difficulty, tags, source_platform, author_or_faculty, url, stock_count, full_content, resource_id),
    )
    if _wants_json():
        return jsonify({"ok": True, "resource_id": resource_id, "material_id": resource_id, "message": f"Updated '{title}'."})
    flash(f"Resource '{title}' updated.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/resources/<int:resource_id>/delete", methods=["POST", "DELETE"])
@app.route("/admin/materials/<int:resource_id>/delete", methods=["POST", "DELETE"])
@safe_route
@admin_required
def admin_delete_resource(resource_id):
    res_item = db.query_one("SELECT id, title, url FROM resources WHERE id = ?", (resource_id,))
    if not res_item:
        if _wants_json():
            return jsonify({"ok": False, "error": "Resource not found."}), 404
        flash("Resource not found.", "error")
        return redirect(url_for("admin"))

    db.execute_db("DELETE FROM resources WHERE id = ?", (resource_id,))
    _remove_local_upload(res_item["url"])
    if _wants_json():
        return jsonify({"ok": True, "message": f"Deleted '{res_item['title']}'."})
    flash(f"Resource '{res_item['title']}' deleted.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/issues/<int:issue_id>/<action>", methods=["POST"])
@safe_route
@admin_required
def admin_manage_issue(issue_id, action):
    issue = db.query_one(
        """
        SELECT ib.issue_id, ib.book_id, ib.resource_id, ib.status, b.title, b.available_copies
        FROM issued_books ib
        JOIN books b ON b.book_id = ib.book_id
        WHERE ib.issue_id = ?
        """,
        (issue_id,),
    )
    if not issue:
        flash("Issue record not found.", "error")
        return redirect(url_for("admin"))

    if action == "approve" and issue["status"] == "pending":
        if int(issue["available_copies"] or 0) <= 0:
            flash(f"Cannot approve '{issue['title']}': no copies available.", "error")
            return redirect(url_for("admin"))
        db.execute_db("UPDATE books SET available_copies = available_copies - 1 WHERE book_id = ?", (issue["book_id"],))
        if issue.get("resource_id"):
            db.execute_db("UPDATE resources SET stock_count = CASE WHEN stock_count > 0 THEN stock_count - 1 ELSE 0 END WHERE id = ?", (issue["resource_id"],))
        db.execute_db("UPDATE issued_books SET status = 'approved', issued_at = ? WHERE issue_id = ?", (config.now_ist_display(), issue_id))
        flash(f"Issue request #{issue_id} approved.", "success")
    elif action == "reject" and issue["status"] == "pending":
        db.execute_db("UPDATE issued_books SET status = 'rejected' WHERE issue_id = ?", (issue_id,))
        flash(f"Issue request #{issue_id} rejected.", "success")
    elif action == "return" and issue["status"] == "approved":
        db.execute_db("UPDATE books SET available_copies = available_copies + 1 WHERE book_id = ?", (issue["book_id"],))
        if issue.get("resource_id"):
            db.execute_db("UPDATE resources SET stock_count = stock_count + 1 WHERE id = ?", (issue["resource_id"],))
        db.execute_db("UPDATE issued_books SET status = 'returned', returned_at = ? WHERE issue_id = ?", (config.now_ist_display(), issue_id))
        flash(f"Book '{issue['title']}' marked as returned.", "success")
    else:
        flash("Invalid action for the current issue status.", "error")

    return redirect(url_for("admin"))


@app.errorhandler(403)
def forbidden_error(err):
    msg = sanitize_text(getattr(err, "description", None) or "Access denied.", max_length=250)
    if _wants_json():
        return jsonify({"ok": False, "error": msg}), 403
    return render_template("error.html", error_code=403, error_title="Access Forbidden", error_message=msg), 403


@app.errorhandler(404)
def not_found_error(err):
    msg = "The page or resource you requested could not be found."
    if _wants_json():
        return jsonify({"ok": False, "error": msg}), 404
    return render_template("error.html", error_code=404, error_title="Page Not Found", error_message=msg), 404


@app.errorhandler(413)
def payload_too_large_error(err):
    msg = "Uploaded file is too large. Maximum allowed PDF size is 16 MB."
    if _wants_json():
        return jsonify({"ok": False, "error": msg}), 413
    return render_template("error.html", error_code=413, error_title="File Too Large", error_message=msg), 413


@app.errorhandler(500)
def internal_server_error(err):
    msg = "An internal server error occurred. Please try again later."
    if _wants_json():
        return jsonify({"ok": False, "error": msg}), 500
    return render_template("error.html", error_code=500, error_title="Internal Server Error", error_message=msg), 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", config.PORT))
    host = "0.0.0.0" if os.environ.get("PORT") or config.FLASK_ENV == "production" else "127.0.0.1"
    app.run(host=host, port=port, debug=config.DEBUG)
