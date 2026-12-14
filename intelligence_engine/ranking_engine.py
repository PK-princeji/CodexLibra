"""Ranking Engine: re-ranks search and filter results by semester proximity and engagement."""

from intelligence_engine.behaviour_engine import tokenize_tags


def _parse_sem(val):
    digits = "".join(c for c in str(val or "") if c.isdigit())
    return int(digits) if digits else 0


def rerank_resources(resources, user=None, query="", expanded_terms=None, user_interactions=None):
    """Re-rank resources using query relevance, user semester/branch alignment, and engagement."""
    query_tokens = set(tokenize_tags(query))
    synonym_tokens = set(expanded_terms or [])
    interactions = user_interactions or {}

    u_branch = (user.get("branch") or "").upper() if user else ""
    u_level = (user.get("course_level") or "") if user else ""
    u_sem = _parse_sem(user.get("semester")) if user else 0

    ranked = []
    for res in resources:
        score = 0.0
        title_lower = (res.get("title") or "").lower()
        tags_lower = (res.get("tags") or "").lower()
        desc_lower = (res.get("description") or "").lower()

        # 1. Exact query + synonym token matching
        for tok in query_tokens:
            if tok in title_lower:
                score += 14.0
            elif tok in tags_lower:
                score += 10.0
            elif tok in desc_lower:
                score += 5.0

        for syn in synonym_tokens:
            if syn not in query_tokens:
                if syn in title_lower:
                    score += 6.0
                elif syn in tags_lower:
                    score += 4.5
                elif syn in desc_lower:
                    score += 2.0

        # 2. User semester & branch alignment
        if user:
            if u_branch and res.get("branch") == u_branch:
                score += 9.0
            if u_level and res.get("course_level") == u_level:
                score += 6.0
            res_sem = int(res.get("semester") or 0)
            if u_sem > 0 and res_sem > 0:
                score += 7.0 / (1.0 + abs(res_sem - u_sem))
            elif res_sem == 0:
                score += 2.5

            inter = interactions.get(res.get("id"), {})
            if inter.get("is_bookmarked"):
                score += 4.0
            if inter.get("is_liked"):
                score += 3.0

        # 3. Past engagement (views + likes)
        views = int(res.get("views") or 0)
        likes = int(res.get("likes") or 0)
        score += min(8.0, (views * 0.015) + (likes * 0.06))

        ranked.append((score, int(res.get("id") or 0), res))

    ranked.sort(key=lambda item: (-item[0], item[1]))
    return [item[2] for item in ranked]
