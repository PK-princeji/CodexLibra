"""CodexLibra comprehensive test suite (OTP, Forgot Password, Filters, Recommendations, Smart Popup & Footer)."""

from html.parser import HTMLParser
import io
import os
import re
import sqlite3
import unittest
from unittest.mock import patch

import app as smart_app
import db
from intelligence_engine import behaviour_engine


class TagChecker(HTMLParser):
    VOID_TAGS = {"meta", "link", "input", "br", "hr", "img", "source"}

    def __init__(self):
        super().__init__()
        self.stack = []

    def handle_starttag(self, tag, attrs):
        if tag not in self.VOID_TAGS:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag in self.VOID_TAGS:
            return
        if not self.stack or self.stack[-1] != tag:
            raise AssertionError(f"Mismatched closing tag </{tag}>; stack={self.stack[-5:]}")
        self.stack.pop()


class CodexLibraTestSuite(unittest.TestCase):
    def setUp(self):
        smart_app.app.config["TESTING"] = True
        self.client = smart_app.app.test_client()
        self.created_user_ids = []
        self.created_emails = []
        self.created_chat_ids = []
        self.created_issue_ids = []
        self.created_branch_msg_ids = []

    def tearDown(self):
        conn = sqlite3.connect(smart_app.config.SQLITE_DB_PATH)
        for bid in self.created_branch_msg_ids:
            conn.execute("DELETE FROM branch_messages WHERE id = ?", (bid,))
        for iid in self.created_issue_ids:
            conn.execute("DELETE FROM issued_books WHERE issue_id = ?", (iid,))
        for cid in self.created_chat_ids:
            conn.execute("DELETE FROM chat_history WHERE chat_id = ?", (cid,))
        for em in self.created_emails:
            conn.execute("DELETE FROM otp_verifications WHERE LOWER(email) = LOWER(?)", (em,))
        for uid in self.created_user_ids:
            conn.execute("DELETE FROM resource_interactions WHERE user_id = ?", (uid,))
            conn.execute("DELETE FROM user_activity WHERE user_id = ?", (uid,))
            conn.execute("DELETE FROM users WHERE user_id = ?", (uid,))
        conn.commit()
        conn.close()

    def _get_csrf(self, path="/login"):
        res = self.client.get(path)
        html = res.get_data(as_text=True)
        match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html) or re.search(
            r'name="csrf-token"[^>]*content="([^"]+)"', html
        ) or re.search(r'data-csrf="([^"]+)"', html)
        self.assertIsNotNone(match, f"CSRF token missing on {path}")
        return match.group(1)

    def _login(self, username, password):
        csrf = self._get_csrf("/login")
        return self.client.post(
            "/login",
            data={"csrf_token": csrf, "username": username, "password": password},
            follow_redirects=True,
        )

    def test_01_clean_login_footer_links_and_html_validity(self):
        login_html = self.client.get("/login").get_data(as_text=True)
        self.assertNotIn("student123", login_html)
        self.assertNotIn("admin123", login_html)
        self.assertNotIn("fillDemo", login_html)
        self.assertIn("Forgot Password?", login_html)

        required_footer_tokens = [
            "https://www.youtube.com/@CodeXElite26",
            "https://www.instagram.com/codexelite_tech",
            "https://www.linkedin.com/in/prince-kumar-685476343/",
            "https://x.com/princeji3242",
            "https://www.facebook.com/profile.php?id=61557410102841",
            "https://wa.me/918986378505",
            "+91 8986378505",
            "tel:+918579042891",
            "tel:+919263065805",
            "mailto:codexelite26@gmail.com",
            "Initiated in August 2024",
            "CodexLibra. Powered by",
            "Need Support?",
            "Govt. Exam Alerts",
        ]
        for route in ["/", "/learning", "/chat", "/login", "/books/1", "/nonexistent-404"]:
            resp = self.client.get(route)
            html = resp.get_data(as_text=True)
            self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
            self.assertNotIn("Weighted by Branch/Sem", html)
            self.assertNotIn("% Match", html)
            self.assertEqual(html.count("<footer"), 1, route)
            self.assertEqual(html.count("</footer>"), 1, route)
            for tok in required_footer_tokens:
                self.assertIn(tok, html, f"Missing {tok} on {route}")
            checker = TagChecker()
            checker.feed(html)
            self.assertEqual(checker.stack, [], f"Unclosed tags on {route}: {checker.stack}")

    def test_02_custom_error_pages_and_security_headers(self):
        res = self.client.get("/")
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "SAMEORIGIN")
        self.assertIn("Content-Security-Policy", res.headers)
        cookies = res.headers.getlist("Set-Cookie")
        self.assertTrue(any("HttpOnly" in c and "SameSite=Lax" in c for c in cookies), cookies)

        res_404 = self.client.get("/api/books/999999", headers={"Accept": "application/json"})
        self.assertEqual(res_404.status_code, 404)
        self.assertFalse(res_404.get_json()["ok"])

        with patch.object(db, "query_all", side_effect=RuntimeError("Simulated DB outage")):
            res_500 = self.client.get("/")
            self.assertEqual(res_500.status_code, 500)
            self.assertIn("Internal Server Error", res_500.get_data(as_text=True))

    def test_03_signup_email_otp_and_forgot_password_flow(self):
        test_email = "otp_tester@example.com"
        self.created_emails.append(test_email)

        with patch.object(smart_app.mailer, "send_otp_email", return_value={"sent": True, "mode": "mock"}):
            csrf = self._get_csrf("/login")
            res = self.client.post(
                "/signup",
                data={
                    "csrf_token": csrf,
                    "full_name": "OTP Test Student",
                    "registration_number": "24010599001",
                    "college_name": "Government Engineering College",
                    "batch_year": "2024-2028",
                    "email": test_email,
                    "mobile": "9876543210",
                    "course_level": "BTech",
                    "branch": "AI-ML",
                    "semester": "5",
                    "target_job": "AI/ML Engineer",
                    "password": "InitialPass123",
                    "confirm_password": "InitialPass123",
                },
                follow_redirects=True,
            )
            self.assertEqual(res.status_code, 200)
            self.assertIn("Verify Your Email", res.get_data(as_text=True))

            user_row = db.query_one(
                "SELECT user_id, is_verified, target_job, registration_number, college_name, batch_year FROM users WHERE LOWER(email) = LOWER(?)",
                (test_email,),
            )
            self.assertIsNotNone(user_row)
            self.created_user_ids.append(user_row["user_id"])
            self.assertEqual(user_row["is_verified"], 0)
            self.assertEqual(user_row["target_job"], "AI/ML Engineer")
            self.assertEqual(user_row["registration_number"], "24010599001")
            self.assertEqual(user_row["college_name"], "Government Engineering College")
            self.assertEqual(user_row["batch_year"], "2024-2028")

            # Unverified account cannot login before OTP
            csrf = self._get_csrf("/login")
            blocked_login = self.client.post(
                "/login",
                data={"csrf_token": csrf, "username": test_email, "password": "InitialPass123"},
                follow_redirects=True,
            )
            self.assertIn("Verify Your Email", blocked_login.get_data(as_text=True))

            # Wrong OTP rejected
            csrf = self._get_csrf("/verify-otp")
            wrong_otp = self.client.post("/verify-otp", data={"csrf_token": csrf, "otp_code": "000000"})
            self.assertIn("Incorrect OTP", wrong_otp.get_data(as_text=True))

            # Correct OTP from otp_verifications verifies & logs user in
            otp_row = db.query_one(
                "SELECT otp_code FROM otp_verifications WHERE LOWER(email) = LOWER(?) AND purpose = 'signup' AND used = 0 ORDER BY id DESC LIMIT 1",
                (test_email,),
            )
            self.assertIsNotNone(otp_row)
            ok_verify = self.client.post(
                "/verify-otp",
                data={"csrf_token": csrf, "otp_code": otp_row["otp_code"]},
                follow_redirects=True,
            )
            self.assertEqual(ok_verify.status_code, 200)
            self.assertIn("Recommended for You", ok_verify.get_data(as_text=True))
            self.assertIn("Important Subjects for Your Target Job", ok_verify.get_data(as_text=True))
            self.assertEqual(db.query_one("SELECT is_verified FROM users WHERE user_id = ?", (user_row["user_id"],))["is_verified"], 1)

            # Logout -> Forgot Password -> Reset Password
            self.client.get("/logout")
            csrf = self._get_csrf("/forgot-password")
            fg = self.client.post("/forgot-password", data={"csrf_token": csrf, "email": test_email}, follow_redirects=True)
            self.assertIn("Reset Password", fg.get_data(as_text=True))

            reset_row = db.query_one(
                "SELECT otp_code FROM otp_verifications WHERE LOWER(email) = LOWER(?) AND purpose = 'reset' AND used = 0 ORDER BY id DESC LIMIT 1",
                (test_email,),
            )
            self.assertIsNotNone(reset_row)
            csrf = self._get_csrf("/reset-password")
            rp = self.client.post(
                "/reset-password",
                data={
                    "csrf_token": csrf,
                    "otp_code": reset_row["otp_code"],
                    "new_password": "NewSecurePass99",
                    "confirm_password": "NewSecurePass99",
                },
                follow_redirects=True,
            )
            self.assertIn("Password updated successfully", rp.get_data(as_text=True))

            # Login with new password succeeds & profile hides DB backend leak
            logged_in = self._login(test_email, "NewSecurePass99")
            self.assertIn("OTP Test Student", logged_in.get_data(as_text=True))
            prof_html = self.client.get("/profile").get_data(as_text=True)
            self.assertIn("24010599001", prof_html)
            self.assertIn("Government Engineering College", prof_html)
            self.assertNotIn("DB:", prof_html)
            self.assertNotIn("SQLITE", prof_html)

    def test_04_expanded_resources_indexes_and_normalized_filters(self):
        conn = sqlite3.connect(smart_app.config.SQLITE_DB_PATH)
        total = conn.execute("SELECT COUNT(*) FROM resources").fetchone()[0]
        distinct_titles = conn.execute("SELECT COUNT(DISTINCT LOWER(title)) FROM resources").fetchone()[0]
        self.assertEqual(total, distinct_titles)
        self.assertGreaterEqual(total, 60)
        empty_notes = conn.execute("SELECT COUNT(*) FROM resources WHERE full_content = '' OR full_content IS NULL").fetchone()[0]
        self.assertEqual(empty_notes, 0)
        bad_authors = conn.execute(
            "SELECT COUNT(*) FROM books WHERE author IN ('Prince Kumar', 'Rahul', 'Rahul Verma', 'Kumar Sir')"
        ).fetchone()[0]
        self.assertEqual(bad_authors, 0)
        mern_res = conn.execute("SELECT author_or_faculty FROM resources WHERE LOWER(title) LIKE '%mern%'").fetchone()
        self.assertIsNotNone(mern_res)
        self.assertIn("Vasan Subramanian", mern_res[0])
        mern_book = conn.execute("SELECT author FROM books WHERE LOWER(title) LIKE '%mern%'").fetchone()
        self.assertIsNotNone(mern_book)
        self.assertIn("Vasan Subramanian", mern_book[0])
        indexes = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()}
        self.assertIn("idx_resources_branch_sem_type", indexes)
        self.assertIn("idx_branch_messages_branch_created", indexes)
        self.assertIn("idx_resources_title_unique", indexes)
        conn.close()

        # Semester 1 Learning Path Step 3 is Sem 1-2 foundation (not GATE PYQ)
        sem1_path = smart_app.recommendation_engine.get_adaptive_learning_path("CSE", 1, {})
        self.assertEqual(len(sem1_path), 3)
        self.assertNotIn("GATE", sem1_path[2]["course_level"])
        self.assertIn(sem1_path[2]["semester"], (1, 2))
        self.assertIn("E. Balagurusamy", sem1_path[2]["author_or_faculty"])

        first_res = db.query_one("SELECT id FROM resources ORDER BY id ASC LIMIT 1")
        print_res = self.client.get(f"/resources/{first_res['id']}/print")
        self.assertEqual(print_res.status_code, 200)
        self.assertIn("Print / Save as PDF", print_res.get_data(as_text=True))
        self.assertIn("UNIT 1", print_res.get_data(as_text=True))

        # Filter normalization: B.Tech -> BTech, PDF Book -> E-Book, 4th -> 4
        for q_url in [
            "/api/resources?level=B.Tech&type=PDF+Book",
            "/api/resources?branch=CSE&semester=4th&type=Notes",
            "/api/resources?q=ML",
            "/api/resources?q=JE",
        ]:
            res = self.client.get(q_url)
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertTrue(data["ok"] and data["count"] >= 1, q_url)

        # SQL injection safe
        sqli = self.client.get("/api/resources?q=' OR '1'='1")
        self.assertEqual(sqli.status_code, 200)
        self.assertTrue(sqli.get_json()["ok"])

    def test_05_dynamic_recommendations_profile_update_and_smart_popup(self):
        self._login("student", "student123")
        csrf = self._get_csrf("/profile")

        # Update profile to ME + SSC JE (Mechanical/Civil) + Sem 4
        upd = self.client.post(
            "/profile/update",
            data={
                "csrf_token": csrf,
                "full_name": "Prince Kumar",
                "mobile": "9876543210",
                "course_level": "Diploma",
                "branch": "ME",
                "semester": "4",
                "target_job": "SSC JE (Mechanical/Civil)",
            },
            follow_redirects=True,
        )
        self.assertEqual(upd.status_code, 200)
        self.assertIn("SSC JE (Mechanical/Civil)", upd.get_data(as_text=True))
        self.assertIn("Thermodynamics", upd.get_data(as_text=True))

        # Home dashboard reflects updated branch & target job recommendations
        home_html = self.client.get("/").get_data(as_text=True)
        self.assertIn("Recommended for You", home_html)
        self.assertIn("Trending in ME", home_html)
        self.assertIn("SSC JE (Mechanical/Civil)", home_html)

        # Smart Popup API returns Sarkari Job alerts + Tele-MANAS 14416 once per session
        pop1 = self.client.get("/api/smart-popup").get_json()
        self.assertTrue(pop1["ok"])
        self.assertTrue(pop1["should_auto_show"])
        self.assertEqual(pop1["branch"], "ME")
        self.assertTrue(any("14416" in h["number"] for h in pop1["wellness_helplines"]))
        self.assertTrue(any("SSC JE" in a["exam"] for a in pop1["job_alerts"]))

        pop2 = self.client.get("/api/smart-popup").get_json()
        self.assertFalse(pop2["should_auto_show"])

        # Restore student profile back to CSE BTech Sem 4
        self.client.post(
            "/profile/update",
            data={
                "csrf_token": csrf,
                "full_name": "Prince Kumar",
                "course_level": "BTech",
                "branch": "CSE",
                "semester": "4",
                "target_job": "Software Developer (SDE)",
            },
        )

    def test_06_rbac_physical_book_issue_pdf_upload_and_chat(self):
        self._login("student", "student123")
        self.assertEqual(self.client.get("/admin").status_code, 403)
        csrf = self._get_csrf("/")

        book_res = db.query_one("SELECT id, stock_count FROM resources WHERE type = 'Book' AND stock_count > 0 LIMIT 1")
        issue_resp = self.client.post(
            f"/resources/{book_res['id']}/issue",
            headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json", "X-CSRFToken": csrf},
        )
        self.assertEqual(issue_resp.status_code, 200)
        issue_id = issue_resp.get_json()["issue_id"]
        self.created_issue_ids.append(issue_id)

        self.client.get("/logout")
        self._login("admin", "admin123")
        admin_csrf = self._get_csrf("/admin")
        self.client.post(f"/admin/issues/{issue_id}/approve", data={"csrf_token": admin_csrf})
        self.client.post(f"/admin/issues/{issue_id}/return", data={"csrf_token": admin_csrf})

        # Valid PDF upload + edit + delete
        ok_pdf = self.client.post(
            "/admin/resources/add",
            data={
                "csrf_token": admin_csrf,
                "title": "CodexLibra PDF Check",
                "type": "E-Book",
                "branch": "CSE",
                "course_level": "BTech",
                "semester": "4",
                "difficulty": "Intermediate",
                "source_platform": "CodexLibra PDF",
                "description": "Valid uploaded PDF.",
                "pdf_file": (io.BytesIO(b"%PDF-1.4\n%%EOF\n"), "check.pdf"),
            },
            content_type="multipart/form-data",
            headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"},
        )
        self.assertEqual(ok_pdf.status_code, 200)
        rid = ok_pdf.get_json()["resource_id"]
        pdf_url = ok_pdf.get_json()["url"]
        with self.client.get(pdf_url) as r:
            self.assertEqual(r.status_code, 200)

        dl = self.client.post(
            f"/admin/resources/{rid}/delete",
            data={"csrf_token": admin_csrf},
            headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"},
        )
        self.assertEqual(dl.status_code, 200)
        self.assertFalse(os.path.exists(os.path.join(smart_app.UPLOAD_FOLDER, os.path.basename(pdf_url))))

        # AI Chat
        chat_res = self.client.post(
            "/api/chat",
            json={"message": "ML and DBMS notes", "branch_code": "CSE"},
            headers={"X-Requested-With": "XMLHttpRequest", "X-CSRFToken": admin_csrf},
        )
        self.assertEqual(chat_res.status_code, 200)
        cd = chat_res.get_json()
        self.created_chat_ids.extend([cd["message_id"], cd["assistant_message"]["message_id"]])

    def test_07_branch_chat_isolation_and_admin_controls(self):
        self._login("admin", "admin123")
        admin_csrf = self._get_csrf("/branch-chat")

        # Admin page includes Registered Students Directory & Admin • CSE navbar badge
        admin_home = self.client.get("/").get_data(as_text=True)
        self.assertIn("Admin &bull; CSE", admin_home)
        admin_html = self.client.get("/admin").get_data(as_text=True)
        self.assertIn("Registered Students Directory", admin_html)

        # Admin posts ME-only notice and CSE-only PDF notice
        me_res = self.client.post(
            "/api/branch-chat/send",
            json={"target_branch": "ME", "target_semester": "4", "message_text": "ME Confidential Thermodynamics Lab Notice", "is_pinned": 1},
            headers={"X-Requested-With": "XMLHttpRequest", "X-CSRFToken": admin_csrf},
        )
        self.assertEqual(me_res.status_code, 200)
        me_id = me_res.get_json()["message"]["id"]
        self.assertIn("IST", me_res.get_json()["message"]["created_at"])
        self.created_branch_msg_ids.append(me_id)

        cse_res = self.client.post(
            "/api/branch-chat/send",
            data={
                "csrf_token": admin_csrf,
                "target_branch": "CSE",
                "target_semester": "4",
                "message_text": "CSE Algo PDF Handout",
                "attachment_title": "CLRS Summary PDF",
                "pdf_file": (io.BytesIO(b"%PDF-1.4\n%%EOF\n"), "clrs.pdf"),
            },
            content_type="multipart/form-data",
            headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"},
        )
        self.assertEqual(cse_res.status_code, 200)
        cse_msg = cse_res.get_json()["message"]
        self.created_branch_msg_ids.append(cse_msg["id"])
        self.assertTrue(cse_msg["attachment_url"].startswith("/uploads/"))

        # Admin Pin toggle + Edit
        pin_res = self.client.post(
            f"/api/branch-chat/{cse_msg['id']}/pin",
            headers={"X-Requested-With": "XMLHttpRequest", "X-CSRFToken": admin_csrf},
        )
        self.assertEqual(pin_res.status_code, 200)
        self.assertEqual(pin_res.get_json()["is_pinned"], 1)

        edit_res = self.client.post(
            f"/api/branch-chat/{cse_msg['id']}/edit",
            json={"message_text": "CSE Algo PDF Handout Updated", "target_branch": "CSE", "target_semester": "4"},
            headers={"X-Requested-With": "XMLHttpRequest", "X-CSRFToken": admin_csrf},
        )
        self.assertEqual(edit_res.status_code, 200)
        self.assertEqual(edit_res.get_json()["message"]["message_text"], "CSE Algo PDF Handout Updated")

        # Switch to Student (branch=CSE) -> verify strict SQL isolation blocks ME messages even with ?branch=ME
        self.client.get("/logout")
        self._login("student", "student123")
        stu_csrf = self._get_csrf("/branch-chat")

        bc_html = self.client.get("/branch-chat").get_data(as_text=True)
        checker = TagChecker()
        checker.feed(bc_html)
        self.assertEqual(checker.stack, [])

        stu_msgs = self.client.get("/api/branch-chat/messages?branch=ME").get_json()["messages"]
        texts = [m["message_text"] for m in stu_msgs]
        self.assertIn("CSE Algo PDF Handout Updated", texts)
        self.assertNotIn("ME Confidential Thermodynamics Lab Notice", texts)

        # Student trying to send to ME is forced to CSE
        stu_send = self.client.post(
            "/api/branch-chat/send",
            json={"target_branch": "ME", "message_text": "Student trying cross-branch post"},
            headers={"X-Requested-With": "XMLHttpRequest", "X-CSRFToken": stu_csrf},
        )
        self.assertEqual(stu_send.status_code, 200)
        stu_msg = stu_send.get_json()["message"]
        self.created_branch_msg_ids.append(stu_msg["id"])
        self.assertEqual(stu_msg["target_branch"], "CSE")

        # Student cannot pin/edit/delete
        self.assertEqual(
            self.client.post(
                f"/api/branch-chat/{cse_msg['id']}/delete",
                headers={"X-Requested-With": "XMLHttpRequest", "X-CSRFToken": stu_csrf},
            ).status_code,
            403,
        )

        # Admin deletes message & cleans uploaded PDF
        self.client.get("/logout")
        self._login("admin", "admin123")
        admin_csrf2 = self._get_csrf("/branch-chat")
        del_res = self.client.post(
            f"/api/branch-chat/{cse_msg['id']}/delete",
            headers={"X-Requested-With": "XMLHttpRequest", "X-CSRFToken": admin_csrf2},
        )
        self.assertEqual(del_res.status_code, 200)
        self.assertFalse(os.path.exists(os.path.join(smart_app.UPLOAD_FOLDER, os.path.basename(cse_msg["attachment_url"]))))

    def test_08_master_admin_analytics_students_git_and_backup(self):
        # Student cannot access Master Admin APIs
        self._login("student", "student123")
        for blocked_path in ["/admin/api/analytics", "/admin/api/students", "/admin/system/backup", "/admin/system/git-log"]:
            self.assertEqual(self.client.get(blocked_path).status_code, 403, blocked_path)

        # Admin login & Master Admin Control Panel HTML validity
        self.client.get("/logout")
        self._login("admin", "admin123")
        admin_html = self.client.get("/admin").get_data(as_text=True)
        checker = TagChecker()
        checker.feed(admin_html)
        self.assertEqual(checker.stack, [])
        self.assertIn("chartDailyTraffic", admin_html)
        self.assertIn("Save System Snapshot (Git Commit)", admin_html)
        admin_csrf = self._get_csrf("/admin")

        # Analytics API + CSV export
        ana = self.client.get("/admin/api/analytics?branch=CSE").get_json()
        self.assertTrue(ana["ok"])
        self.assertIn("daily_traffic", ana)
        self.assertIn("branch_breakdown", ana)
        self.assertIn("trending_subjects", ana)
        csv_resp = self.client.get("/admin/analytics/export.csv?branch=ALL")
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn("Branch Summary", csv_resp.get_data(as_text=True))

        # Student filter, edit, block/unblock check
        stu_row = db.query_one("SELECT user_id, branch, semester FROM users WHERE username = 'student'")
        stu_id = stu_row["user_id"]
        stu_list = self.client.get("/admin/api/students?q=student").get_json()
        self.assertTrue(stu_list["ok"] and stu_list["count"] >= 1)

        tog1 = self.client.post(
            f"/admin/students/{stu_id}/toggle-status",
            headers={"X-Requested-With": "XMLHttpRequest", "X-CSRFToken": admin_csrf},
        ).get_json()
        self.assertTrue(tog1["ok"] and tog1["is_active"] == 0)

        # Blocked student cannot login
        self.client.get("/logout")
        blocked = self._login("student", "student123")
        self.assertIn("suspended/blocked", blocked.get_data(as_text=True))

        # Re-activate student as Admin
        self._login("admin", "admin123")
        admin_csrf = self._get_csrf("/admin")
        tog2 = self.client.post(
            f"/admin/students/{stu_id}/toggle-status",
            headers={"X-Requested-With": "XMLHttpRequest", "X-CSRFToken": admin_csrf},
        ).get_json()
        self.assertTrue(tog2["ok"] and tog2["is_active"] == 1)

        # Physical book stock update + restore
        book = db.query_one("SELECT book_id, available_copies FROM books ORDER BY book_id LIMIT 1")
        orig_stock = book["available_copies"]
        stk = self.client.post(
            f"/admin/books/{book['book_id']}/stock",
            json={"available_copies": orig_stock + 2},
            headers={"X-Requested-With": "XMLHttpRequest", "X-CSRFToken": admin_csrf},
        ).get_json()
        self.assertEqual(stk["available_copies"], orig_stock + 2)
        self.client.post(
            f"/admin/books/{book['book_id']}/stock",
            json={"available_copies": orig_stock},
            headers={"X-Requested-With": "XMLHttpRequest", "X-CSRFToken": admin_csrf},
        )

        # Git log API + DB backup download + restore validation
        git_res = self.client.get("/admin/system/git-log")
        self.assertEqual(git_res.status_code, 200)
        self.assertTrue(git_res.get_json()["ok"])

        bk_resp = self.client.get("/admin/system/backup")
        self.assertEqual(bk_resp.status_code, 200)
        bk_bytes = bk_resp.data
        self.assertTrue(bk_bytes.startswith(b"SQLite format 3\x00"))

        bad_restore = self.client.post(
            "/admin/system/restore",
            data={"csrf_token": admin_csrf, "db_file": (io.BytesIO(b"not-a-sqlite-db"), "bad.db")},
            content_type="multipart/form-data",
            headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"},
        )
        self.assertEqual(bad_restore.status_code, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
