"""Gmail SMTP OTP mailer using MIMEText + TLS with clear error logging & IST timestamps."""

from datetime import timedelta
from email.mime.text import MIMEText
import os
import smtplib
import config


def send_otp_email(to_email, otp_code, purpose="Verification"):
    """Send a 6-digit OTP email via Gmail SMTP (smtp.gmail.com:587 TLS)."""
    now_ist = config.now_ist()
    exp_ist = config.now_ist_display(now_ist + timedelta(minutes=10))
    print(f"[OTP DEBUG {config.now_ist_display(now_ist)}] {to_email}: {otp_code} ({purpose})", flush=True)

    sender = (os.environ.get("MAIL_USERNAME") or config.MAIL_USERNAME or "").strip()
    password = (os.environ.get("MAIL_PASSWORD") or config.MAIL_PASSWORD or "").replace(" ", "").strip()
    host = (os.environ.get("MAIL_SERVER") or config.MAIL_SERVER or "smtp.gmail.com").strip()
    port = int(os.environ.get("MAIL_PORT") or config.MAIL_PORT or 587)

    if not sender or not password:
        msg = "MAIL_USERNAME or MAIL_PASSWORD is missing in .env."
        print("SMTP ERROR:", msg, flush=True)
        return {"sent": False, "error": msg, "mode": "missing_config"}

    body = (
        f"Hello,\n\n"
        f"Your CodexLibra 6-digit {purpose.lower()} OTP code is: {otp_code}\n"
        f"This OTP is valid for 10 minutes (until {exp_ist}). Please do not share it with anyone.\n\n"
        f"-- CodexLibra (Powered by CodexElite)\n"
        f"Support: codexelite26@gmail.com\n"
    )

    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = f"CodexLibra {purpose} OTP: {otp_code}"
    msg["From"] = sender
    msg["To"] = to_email

    try:
        with smtplib.SMTP(host, port, timeout=15) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(sender, password)
            server.sendmail(sender, [to_email], msg.as_string())
        return {"sent": True, "mode": "smtp"}
    except Exception as e:
        print("SMTP ERROR:", e, flush=True)
        return {"sent": False, "error": str(e), "mode": "smtp_error"}
