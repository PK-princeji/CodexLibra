"""Search Engine: live autocomplete, synonym expansion, dynamic filters, and ranked search."""

import db
from intelligence_engine import behaviour_engine, ranking_engine

SYNONYM_MAP = {
    "ml": ["machine", "learning", "regression", "svm", "pca", "scikit-learn"],
    "ai": ["artificial", "intelligence", "deep", "neural", "nlp", "vision", "transformers"],
    "dsa": ["data", "structures", "algorithms", "trees", "graphs", "dp", "dynamic", "sorting"],
    "dbms": ["database", "sql", "mysql", "normalization", "bcnf", "acid", "indexing"],
    "os": ["operating", "systems", "paging", "deadlock", "scheduling", "kernel", "virtual"],
    "cn": ["computer", "networks", "tcp", "ip", "routing", "subnetting", "osi", "csma"],
    "web": ["html5", "css3", "javascript", "react", "flask", "django", "mern", "git"],
    "je": ["ssc", "rrb", "diploma", "technical", "pyq"],
    "dl": ["deep", "learning", "neural", "cnn", "transformers"],
    "nlp": ["natural", "language", "processing", "bert", "transformers"],
    "cv": ["computer", "vision", "cnn", "yolo", "resnet"],
    "som": ["strength", "materials", "bending", "torsion", "mohr"],
    "thermo": ["thermodynamics", "entropy", "rankine", "carnot"],
    "pyq": ["gate", "question", "papers", "semester", "exam"],
}


def expand_query_terms(query):
    """Expand engineering acronyms (ML, AI, DSA, DBMS, OS, CN, Web, JE) into search terms."""
    tokens = behaviour_engine.tokenize_tags(query)
    expanded = list(tokens)
    for tok in tokens:
        for syn in SYNONYM_MAP.get(tok, []):
            if syn not in expanded:
                expanded.append(syn)
    return tokens, expanded


TYPE_ALIASES = {
    "book": "Book",
    "e-book": "E-Book",
    "ebook": "E-Book",
    "pdf": "E-Book",
    "pdf book": "E-Book",
    "pdf_book": "E-Book",
    "pdf / ebook": "E-Book",
    "video": "Video",
    "lecture": "Video",
    "video lecture": "Video",
    "lecture_video": "Video",
    "notes": "Notes",
    "handwritten notes": "Notes",
    "handwritten_notes": "Notes",
    "pyq": "PYQ",
    "pyqs": "PYQ",
    "gate pyq": "PYQ",
    "gate_pyq": "PYQ",
    "practical manual": "Practical Manual",
}

LEVEL_ALIASES = {
    "diploma": "Diploma",
    "btech": "BTech",
    "b.tech": "BTech",
    "gate": "GATE",
}


def normalize_type_filter(val):
    clean = (val or "").strip().lower()
    if not clean or clean == "all":
        return "ALL"
    return TYPE_ALIASES.get(clean, val.strip())


def normalize_level_filter(val):
    clean = (val or "").strip().lower()
    if not clean or clean == "all":
        return "ALL"
    return LEVEL_ALIASES.get(clean, val.strip())


def search_resources(
    query="",
    branch="ALL",
    semester="ALL",
    r_type="ALL",
    difficulty="ALL",
    course_level="ALL",
    user=None,
):
    """Filter resources via parameterized SQL, expand synonyms, and re-rank via ranking_engine."""
    clauses = []
    params = []

    norm_type = normalize_type_filter(r_type)
    norm_level = normalize_level_filter(course_level)

    if branch and branch.upper() != "ALL":
        clauses.append("branch = ?")
        params.append(branch.upper())
    if norm_level != "ALL":
        clauses.append("course_level = ?")
        params.append(norm_level)
    if norm_type != "ALL":
        clauses.append("type = ?")
        params.append(norm_type)
    if difficulty and difficulty.lower() != "all":
        clauses.append("difficulty = ?")
        params.append(difficulty)
    if semester and str(semester).lower() != "all":
        sem_digits = "".join(c for c in str(semester) if c.isdigit())
        if sem_digits:
            clauses.append("(semester = ? OR semester = 0)")
            params.append(int(sem_digits))

    tokens, expanded = expand_query_terms(query)
    if expanded:
        like_clauses = []
        for term in expanded[:10]:
            like_val = f"%{term}%"
            like_clauses.append(
                "(LOWER(title) LIKE LOWER(?) OR LOWER(tags) LIKE LOWER(?) OR LOWER(description) LIKE LOWER(?) OR LOWER(source_platform) LIKE LOWER(?))"
            )
            params.extend([like_val, like_val, like_val, like_val])
        clauses.append(f"({' OR '.join(like_clauses)})")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = db.query_all(f"SELECT * FROM resources {where_sql} ORDER BY id ASC", tuple(params))

    interactions = behaviour_engine.get_user_interactions_map(user["user_id"]) if user else {}
    ranked = ranking_engine.rerank_resources(
        rows,
        user=user,
        query=query,
        expanded_terms=expanded,
        user_interactions=interactions,
    )
    for r in ranked:
        inter = interactions.get(r["id"], {})
        r["is_bookmarked"] = bool(inter.get("is_bookmarked", False))
        r["is_liked"] = bool(inter.get("is_liked", False))
        r["completion_pct"] = int(inter.get("completion_pct", 0))
    return ranked


def get_autocomplete_suggestions(query, user=None, limit=8):
    """Return live autocomplete suggestions using synonym expansion and ranking."""
    clean_q = (query or "").strip()
    if len(clean_q) < 2:
        return []

    _, expanded = expand_query_terms(clean_q)
    matched = search_resources(query=clean_q, user=user)

    suggestions = []
    for r in matched[:limit]:
        suggestions.append(
            {
                "kind": r["type"],
                "resource_id": r["id"],
                "title": r["title"],
                "subtitle": f"{r['branch']} • {r['course_level']} • {r['difficulty']} • {r['source_platform']}",
                "filter_query": r["title"],
                "url": r["url"],
            }
        )

    # Also suggest matching physical books from legacy books table if space left
    if len(suggestions) < limit:
        like_q = f"%{clean_q}%"
        book_rows = db.query_all(
            "SELECT book_id, title, author, available_copies FROM books WHERE LOWER(title) LIKE LOWER(?) OR LOWER(subject) LIKE LOWER(?) LIMIT 2",
            (like_q, like_q),
        )
        seen_titles = {s["title"].lower() for s in suggestions}
        for b in book_rows:
            if b["title"].lower() not in seen_titles:
                suggestions.append(
                    {
                        "kind": "Library Book",
                        "title": b["title"],
                        "subtitle": f"By {b['author']} (Stock: {b['available_copies']})",
                        "url": f"/books/{b['book_id']}",
                        "filter_query": b["title"],
                    }
                )

    return suggestions[:limit]
