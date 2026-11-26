from datetime import datetime, timedelta, timezone
import os
import secrets
try:
    from zoneinfo import ZoneInfo
    IST_TZ = ZoneInfo("Asia/Kolkata")
except Exception:
    IST_TZ = timezone(timedelta(hours=5, minutes=30))

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def now_ist():
    """Return timezone-aware current datetime in Indian Standard Time (Asia/Kolkata)."""
    return datetime.now(IST_TZ)


def now_ist_epoch():
    """Return integer epoch seconds computed from IST timezone-aware datetime."""
    return int(now_ist().timestamp())


def now_ist_display(dt=None):
    """Format an IST datetime cleanly as 'DD MMM YYYY, hh:mm AM/PM IST'."""
    target = dt if dt is not None else now_ist()
    if target.tzinfo is None:
        target = target.replace(tzinfo=IST_TZ)
    else:
        target = target.astimezone(IST_TZ)
    return target.strftime("%d %b %Y, %I:%M %p IST")


def format_ist_timestamp(value):
    """Convert stored UTC SQLite timestamp ('YYYY-MM-DD HH:MM:SS') or passthrough IST string."""
    if not value:
        return ""
    raw = str(value).strip()
    if raw.endswith("IST"):
        return raw
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            dt_utc = datetime.strptime(raw[:19], fmt).replace(tzinfo=timezone.utc)
            return dt_utc.astimezone(IST_TZ).strftime("%d %b %Y, %I:%M %p IST")
        except ValueError:
            continue
    return raw


def _load_env_file(env_path):
    """Load environment variables from .env via python-dotenv or built-in fallback."""
    try:
        from dotenv import load_dotenv
        load_dotenv(env_path, override=False)
        return
    except ImportError:
        pass

    if not os.path.exists(env_path):
        return

    with open(env_path, "r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and not os.environ.get(key):
                os.environ[key] = value


_load_env_file(os.path.join(BASE_DIR, ".env"))


def _env_bool(name, default=False):
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


FLASK_ENV = os.environ.get("FLASK_ENV", "production").strip().lower()
DEBUG = _env_bool("FLASK_DEBUG", default=False)
PORT = int(os.environ.get("PORT", "5000"))

SECRET_KEY = os.environ.get("SECRET_KEY", "").strip()
if not SECRET_KEY:
    if FLASK_ENV == "production":
        raise RuntimeError("SECRET_KEY environment variable must be set in production.")
    # Ephemeral key for local dev only if .env is absent
    SECRET_KEY = secrets.token_hex(32)

# Secure session cookie settings
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", default=(FLASK_ENV == "production"))
SESSION_LIFETIME_HOURS = int(os.environ.get("SESSION_LIFETIME_HOURS", "2"))

# MySQL Database Configuration (sourced from environment / .env)
DB_HOST = os.environ.get("DB_HOST", "localhost")
DB_PORT = int(os.environ.get("DB_PORT", "3306"))
DB_USER = os.environ.get("DB_USER", "")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
DB_NAME = os.environ.get("DB_NAME", "smart_library")

# Local SQLite fallback database path
SQLITE_DB_PATH = os.environ.get("SQLITE_DB_PATH") or os.path.join(BASE_DIR, "smart_library.db")

# Gmail SMTP Configuration (loaded from .env)
MAIL_SERVER = os.environ.get("MAIL_SERVER", "smtp.gmail.com").strip()
MAIL_PORT = int(os.environ.get("MAIL_PORT", "587"))
MAIL_USERNAME = os.environ.get("MAIL_USERNAME", "").strip()
MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "").strip()
