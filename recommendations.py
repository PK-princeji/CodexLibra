"""Activity-based recommendation engine and related library books lookup."""

import re
import config
import db

RELATED_BRANCH_MAP = {
    "AI-ML": {"CSE", "GEN"},
    "CSE": {"AI-ML", "GEN"},
    "ECE": {"EE", "CSE"},
    "EE": {"ECE"},
    "ME": {"CE"},
    "CE": {"ME"},
}

BRANCH_BOOK_KEYWORDS = {
    "CSE": ["python", "mern", "data structures", "algorithms", "computer"],
    "AI-ML": ["python", "data structures", "algorithms", "mathematics", "computer"],
    "ECE": ["digital", "electronics", "physics", "mathematics"],
    "EE": ["electronics", "mathematics", "physics"],
    "ME": ["physics", "mathematics"],
    "CE": ["physics", "mathematics"],
    "GEN": ["mathematics", "physics"],
}


def record_activity(user_id, action_type, resource_id=None, search_query=""):
    """Insert a user_activity row for a logged-in user."""
    if not user_id or action_type not in ("view", "bookmark", "search"):
        return None
    clean_query = (search_query or "").strip()[:255]
    return db.execute_db(
        "INSERT INTO user_activity (user_id, resource_id, action_type, search_query, timestamp) VALUES (?, ?, ?, ?, ?)",
        (user_id, resource_id, action_type, clean_query, config.now_ist_display()),
    )


SUBJECT_BOOK_ALIASES = {
    "dbms": ["computer", "python", "data"],
    "database": ["computer", "python", "data"],
    "operating": ["computer", "python"],
    "networks": ["computer", "python"],
    "algorithms": ["data", "structures", "computer"],
    "javascript": ["web", "mern", "computer"],
    "react": ["web", "mern", "computer"],
    "html5": ["web", "mern", "computer"],
    "flask": ["python", "web", "computer"],
    "django": ["python", "web", "computer"],
    "sql": ["python", "computer"],
    "machine": ["python", "mathematics", "computer"],
    "deep": ["python", "mathematics", "computer"],
    "digital": ["digital", "electronics"],
    "thermodynamics": ["physics", "mathematics"],
    "strength": ["physics", "mathematics"],
    "calculus": ["mathematics"],
    "algebra": ["mathematics"],
    "aptitude": ["mathematics"],
}


def get_related_books(subject_name="", title="", limit=3):
    """Find physical library books matching a subject or resource title."""
    tokens = [
        t for t in re.findall(r"[a-z0-9]+", f"{subject_name} {title}".lower())
        if len(t) >= 3 and t not in ("and", "for", "with", "the", "notes", "book", "gate", "btech", "diploma")
    ]
    expanded_tokens = list(tokens)
    for tok in tokens:
        expanded_tokens.extend(SUBJECT_BOOK_ALIASES.get(tok, []))

    books = db.query_all(
        "SELECT book_id, title, author, subject, available_copies FROM books ORDER BY available_copies DESC, book_id ASC"
    )
    if not expanded_tokens:
        return [b for b in books if b["available_copies"] > 0][:limit]

    scored = []
    for book in books:
        haystack = f"{book['title']} {book['subject']} {book['author']}".lower()
        score = sum(3 if tok in book["title"].lower() else 2 for tok in expanded_tokens if tok in haystack)
        if score > 0:
            if book["available_copies"] > 0:
                score += 1
            scored.append((score, book))

    scored.sort(key=lambda item: (-item[0], -item[1]["available_copies"], item[1]["book_id"]))
    return [b for _, b in scored[:limit]]


def get_recommendations(user=None, limit=6):
    """Return personalized recommendations for logged-in users or top trending for guests."""
    all_materials = db.query_all(
        """
        SELECT sm.material_id, sm.branch_id, sm.subject_id, sm.title, sm.material_type, sm.level,
               sm.semester, sm.source_platform, sm.author_or_faculty, sm.resource_url, sm.summary_notes,
               b.code AS branch_code, b.name AS branch_name, s.name AS subject_name
        FROM study_materials sm
        JOIN branches b ON b.branch_id = sm.branch_id
        JOIN subjects s ON s.subject_id = sm.subject_id
        ORDER BY sm.material_id
        """
    )
    if not all_materials:
        return {"heading": "Top Trending Resources", "subtitle": "", "materials": [], "books": []}

    # Popularity counts across all users from user_activity
    pop_rows = db.query_all(
        """
        SELECT resource_id,
               SUM(CASE WHEN action_type = 'bookmark' THEN 3 WHEN action_type = 'view' THEN 2 ELSE 1 END) AS pop_score,
               COUNT(*) AS hits
        FROM user_activity
        WHERE resource_id IS NOT NULL
        GROUP BY resource_id
        """
    )
    pop_map = {r["resource_id"]: (r["pop_score"] or 0, r["hits"] or 0) for r in pop_rows}

    if not user:
        ranked = sorted(
            all_materials,
            key=lambda m: (-pop_map.get(m["material_id"], (0, 0))[0], m["material_id"]),
        )
        for m in ranked:
            m["rec_reason"] = (
                f"Trending ({pop_map[m['material_id']][1]} interactions)"
                if m["material_id"] in pop_map
                else f"Featured {m['level']} ({m['branch_code']})"
            )
        books = db.query_all(
            "SELECT book_id, title, author, subject, available_copies FROM books WHERE available_copies > 0 ORDER BY available_copies DESC LIMIT 3"
        )
        return {
            "heading": "Top Trending Resources",
            "subtitle": "Most viewed and bookmarked engineering materials across the platform",
            "materials": ranked[:limit],
            "books": books,
        }

    # Logged-in personalization: user profile + recent user_activity + bookmarks
    uid = user["user_id"]
    u_branch = (user.get("branch") or "CSE").upper()
    u_level = user.get("course_level") or "BTech"
    u_sem = user.get("semester") or "1st"

    recent_acts = db.query_all(
        """
        SELECT ua.action_type, ua.resource_id, ua.search_query,
               s.name AS subject_name, b.code AS branch_code
        FROM user_activity ua
        LEFT JOIN study_materials sm ON sm.material_id = ua.resource_id
        LEFT JOIN subjects s ON s.subject_id = sm.subject_id
        LEFT JOIN branches b ON b.branch_id = sm.branch_id
        WHERE ua.user_id = ?
        ORDER BY ua.id DESC
        LIMIT 30
        """,
        (uid,),
    )

    interest_terms = set()
    interacted_subjects = set()
    interacted_ids = set()
    for act in recent_acts:
        if act["resource_id"]:
            interacted_ids.add(act["resource_id"])
        if act["subject_name"]:
            interacted_subjects.add(act["subject_name"].lower())
        if act["search_query"]:
            for tok in re.findall(r"[a-z0-9]+", act["search_query"].lower()):
                if len(tok) >= 2:
                    interest_terms.add(tok)

    related_branches = RELATED_BRANCH_MAP.get(u_branch, set())
    scored = []
    for mat in all_materials:
        score = 0
        reasons = []
        if mat["branch_code"] == u_branch:
            score += 10
            reasons.append(u_branch)
        elif mat["branch_code"] in related_branches:
            score += 4

        if mat["level"] == u_level:
            score += 8
            reasons.append(u_level)
        if mat["semester"] == u_sem:
            score += 4
            reasons.append(f"Sem {u_sem}")

        subj_lower = mat["subject_name"].lower()
        if subj_lower in interacted_subjects:
            score += 7
            reasons.append("Based on recent views")

        haystack = f"{mat['title']} {subj_lower} {mat['summary_notes']}".lower()
        if any(term in haystack for term in interest_terms):
            score += 6
            if "Matches your search" not in reasons:
                reasons.append("Matches your search")

        pop_score = pop_map.get(mat["material_id"], (0, 0))[0]
        score += min(pop_score, 6)

        if mat["material_id"] in interacted_ids:
            score += 1

        mat_copy = dict(mat)
        mat_copy["rec_reason"] = " • ".join(reasons[:2]) if reasons else f"Popular in {mat['branch_code']}"
        scored.append((score, -mat["material_id"], mat_copy))

    scored.sort(key=lambda item: (-item[0], item[1]))
    top_materials = [m for _, _, m in scored[:limit]]

    # Matching physical library books for user's branch & search terms
    book_keywords = list(BRANCH_BOOK_KEYWORDS.get(u_branch, [])) + list(interest_terms)
    all_books = db.query_all(
        "SELECT book_id, title, author, subject, available_copies FROM books ORDER BY available_copies DESC, book_id ASC"
    )
    matched_books = []
    for book in all_books:
        b_text = f"{book['title']} {book['subject']}".lower()
        b_score = sum(2 for kw in book_keywords if kw in b_text)
        if b_score > 0:
            matched_books.append((b_score + (1 if book["available_copies"] > 0 else 0), book))
    matched_books.sort(key=lambda x: (-x[0], x[1]["book_id"]))
    rec_books = [b for _, b in matched_books[:3]] or all_books[:3]

    return {
        "heading": "Recommended for You",
        "subtitle": f"Personalized for {u_level} • {u_branch} (Sem {u_sem}) & your recent activity",
        "materials": top_materials,
        "books": rec_books,
    }
