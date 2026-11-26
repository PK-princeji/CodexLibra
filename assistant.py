"""CodexLibra Smart Engineering & GATE Study Assistant backed by intelligence_engine."""

import re
import db
from intelligence_engine import search_engine

STOPWORDS = {
    "a", "an", "the", "is", "are", "was", "were", "am", "be", "to", "of", "in",
    "on", "for", "and", "or", "with", "about", "from", "by", "at", "as", "it",
    "this", "that", "these", "those", "i", "me", "my", "we", "you", "your",
    "can", "could", "would", "should", "will", "do", "does", "did", "have",
    "has", "had", "want", "need", "give", "show", "tell", "find", "get",
    "please", "help", "study", "material", "materials", "resource", "resources",
    "book", "books", "notes", "pdf", "video", "lecture", "lectures", "link",
    "links", "best", "free", "karo", "chahiye", "mujhe", "bhai", "sir", "ka",
    "ki", "ke", "ko", "se", "mein", "aur", "hai", "kya", "batao", "do",
}


def generate_study_reply(query_text, branch_code="GEN", user=None):
    """Search CodexLibra resources & books using search_engine + synonym expansion."""
    raw_lower = (query_text or "").lower()
    tokens = [t for t in re.findall(r"[a-z0-9.+-]+", raw_lower) if len(t) >= 2 and t not in STOPWORDS]
    clean_query = " ".join(tokens) if tokens else query_text

    matched_resources = search_engine.search_resources(
        query=clean_query,
        branch=branch_code if branch_code not in ("ALL", "GEN", "") else "ALL",
        user=user,
    )
    if not matched_resources and branch_code not in ("ALL", "GEN", ""):
        matched_resources = search_engine.search_resources(query=clean_query, user=user)

    top_resources = matched_resources[:5]

    all_books = db.query_all("SELECT book_id, title, author, subject, available_copies FROM books ORDER BY book_id")
    matched_books = []
    for book in all_books:
        text = f"{book['title']} {book['author']} {book['subject']}".lower()
        if any(kw in text for kw in tokens):
            matched_books.append(book)
    matched_books = matched_books[:3]

    if not top_resources and not matched_books:
        top_resources = db.query_all("SELECT * FROM resources ORDER BY views DESC, id ASC LIMIT 4")
        reply_text = (
            "CodexLibra Assistant searched the catalog. Try asking about 'DSA', 'ML', 'AI', 'DBMS', "
            "'OS', 'CN', 'Web', 'Thermodynamics', 'SSC JE', or 'GATE 2025 PYQ'. Top recommended resources:"
        )
    else:
        highlights = []
        for r in top_resources[:2]:
            snippet = r["description"].strip()
            if len(snippet) > 170:
                snippet = snippet[:167] + "..."
            highlights.append(f"• {r['title']} ({r['course_level']} | {r['branch']} | {r['difficulty']}): {snippet}")
        reply_text = (
            f"Found {len(top_resources)} CodexLibra resource(s)"
            + (f" and {len(matched_books)} library book(s)" if matched_books else "")
            + " matching your query:\n\n"
            + "\n".join(highlights)
        )

    formatted_materials = [
        {
            "material_id": r["id"],
            "title": r["title"],
            "branch_code": r["branch"],
            "subject_name": r["type"],
            "level": r["course_level"],
            "material_type": r["type"],
            "source_platform": r["source_platform"],
            "resource_url": r["url"],
            "download_url": f"/resources/{r['id']}/download",
        }
        for r in top_resources
    ]
    formatted_books = [
        {
            "book_id": b["book_id"],
            "title": b["title"],
            "author": b["author"],
            "available_copies": b["available_copies"],
            "preview_url": f"/books/{b['book_id']}",
        }
        for b in matched_books
    ]

    return {
        "reply": reply_text,
        "materials": formatted_materials,
        "books": formatted_books,
    }
