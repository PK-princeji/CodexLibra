"""Recommendation Engine: TF-IDF tag similarity, weighted adaptive feed & learning paths."""

from collections import Counter
import math
import random
import db
from intelligence_engine import behaviour_engine
import seed_data

RELATED_BRANCHES = {
    "AI-ML": {"CSE", "GEN"},
    "CSE": {"AI-ML", "GEN"},
    "ECE": {"EE", "CSE"},
    "EE": {"ECE"},
    "ME": {"CE"},
    "CE": {"ME"},
}

DIFFICULTY_ORDER = {"Beginner": 1, "Intermediate": 2, "Advanced": 3}


def _build_idf(docs_tokens):
    total_docs = max(len(docs_tokens), 1)
    df = Counter()
    for tokens in docs_tokens:
        for tok in set(tokens):
            df[tok] += 1
    return {tok: math.log((total_docs + 1.0) / (freq + 1.0)) + 1.0 for tok, freq in df.items()}


def _cosine_tfidf(vec_a_counts, vec_b_tokens, idf_map):
    if not vec_a_counts or not vec_b_tokens:
        return 0.0
    b_counts = Counter(vec_b_tokens)
    vec_a = {tok: float(weight) * idf_map.get(tok, 1.0) for tok, weight in vec_a_counts.items()}
    vec_b = {tok: float(cnt) * idf_map.get(tok, 1.0) for tok, cnt in b_counts.items()}

    dot = sum(vec_a[t] * vec_b[t] for t in vec_a if t in vec_b)
    norm_a = math.sqrt(sum(v * v for v in vec_a.values()))
    norm_b = math.sqrt(sum(v * v for v in vec_b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return min(1.0, dot / (norm_a * norm_b))


def _parse_sem(val):
    digits = "".join(c for c in str(val or "") if c.isdigit())
    return int(digits) if digits else 0


def _enrich_resource(res, interactions_map, reason="", score_pct=None):
    item = dict(res)
    inter = interactions_map.get(res["id"], {})
    item["is_bookmarked"] = bool(inter.get("is_bookmarked", False))
    item["is_liked"] = bool(inter.get("is_liked", False))
    item["completion_pct"] = int(inter.get("completion_pct", 0))
    if reason:
        item["rec_reason"] = reason
    if score_pct is not None:
        item["match_score"] = score_pct
    return item


def get_adaptive_learning_path(branch, semester, interactions_map):
    """Build Beginner -> Intermediate -> Advanced semester learning progression."""
    sem_val = int(semester or 1)
    rows = db.query_all(
        """
        SELECT * FROM resources
        WHERE (branch = ? OR branch = 'GEN')
          AND NOT (? <= 4 AND course_level = 'GATE' AND type = 'PYQ')
          AND NOT (? <= 2 AND (semester = 0 OR semester > 2))
        ORDER BY CASE difficulty WHEN 'Beginner' THEN 1 WHEN 'Intermediate' THEN 2 ELSE 3 END,
                 CASE WHEN semester = 0 THEN 99 ELSE ABS(semester - ?) END ASC,
                 CASE WHEN branch = ? THEN 0 ELSE 1 END ASC,
                 likes DESC
        """,
        (branch, sem_val, sem_val, sem_val, branch),
    )
    # Fallback without strict <=2 filter if a branch lacks early-semester items
    if len({r["difficulty"] for r in rows}) < 3:
        rows = db.query_all(
            """
            SELECT * FROM resources
            WHERE (branch = ? OR branch = 'GEN')
              AND NOT (? <= 4 AND course_level = 'GATE' AND type = 'PYQ')
            ORDER BY CASE difficulty WHEN 'Beginner' THEN 1 WHEN 'Intermediate' THEN 2 ELSE 3 END,
                     CASE WHEN semester = 0 THEN 99 ELSE ABS(semester - ?) END ASC,
                     CASE WHEN branch = ? THEN 0 ELSE 1 END ASC,
                     likes DESC
            """,
            (branch, sem_val, sem_val, branch),
        )
    path = []
    seen_diff = set()
    for stage in ("Beginner", "Intermediate", "Advanced"):
        for r in rows:
            if r["difficulty"] == stage and stage not in seen_diff:
                seen_diff.add(stage)
                path.append(
                    _enrich_resource(
                        r,
                        interactions_map,
                        reason=f"Step {DIFFICULTY_ORDER[stage]}: {stage}",
                    )
                )
                break
    return path


def _weighted_sample_unique(scored_items, k):
    """Select up to k unique items using weight-biased sampling so reloads stay relevant yet fresh."""
    pool = list(scored_items)
    selected = []
    while pool and len(selected) < k:
        weights = [max(0.05, float(item[0])) for item in pool]
        chosen = random.choices(pool, weights=weights, k=1)[0]
        selected.append(chosen)
        pool.remove(chosen)
    return selected


def get_because_you_viewed(user_id, all_resources, idf_map, interactions_map, limit=4):
    """Find resources most similar via TF-IDF to the user's most recently viewed item."""
    if not user_id:
        return None, []
    last_view = db.query_one(
        """
        SELECT r.* FROM user_activity ua
        JOIN resources r ON r.id = ua.resource_id
        WHERE ua.user_id = ? AND ua.action_type IN ('view', 'bookmark', 'like')
        ORDER BY ua.id DESC
        LIMIT 1
        """,
        (user_id,),
    )
    if not last_view:
        return None, []

    anchor_tokens = Counter(behaviour_engine.tokenize_tags(f"{last_view['tags']} {last_view['title']} {last_view['branch']}"))
    similar = []
    for res in all_resources:
        if res["id"] == last_view["id"]:
            continue
        res_tokens = behaviour_engine.tokenize_tags(f"{res['tags']} {res['title']} {res['branch']}")
        sim = _cosine_tfidf(anchor_tokens, res_tokens, idf_map)
        if res["branch"] == last_view["branch"]:
            sim = min(1.0, sim + 0.15)
        if sim > 0.05:
            similar.append((sim, _enrich_resource(res, interactions_map, reason="Related to your last read")))

    similar.sort(key=lambda x: (-x[0], -x[1]["likes"]))
    return last_view["title"], [item[1] for item in similar[:limit]]


def get_target_job_subjects(branch, target_job):
    """Return top 4-5 must-study subjects and direct Study Hub links for a branch & target job."""
    clean_branch = (branch or "CSE").upper()
    valid_jobs = seed_data.BRANCH_TARGET_JOBS.get(clean_branch, seed_data.BRANCH_TARGET_JOBS["GEN"])
    selected_job = target_job if target_job in seed_data.TARGET_JOB_SUBJECTS else valid_jobs[0]
    subjects = seed_data.TARGET_JOB_SUBJECTS.get(selected_job, [])
    return {
        "target_job": selected_job,
        "subjects": [
            {"name": subj_name, "query": q, "url": f"/learning?q={q}"}
            for subj_name, q in subjects[:5]
        ],
    }


def get_adaptive_feed(user=None, limit=6):
    """Build complete YouTube/Netflix-style adaptive feed sections for CodexLibra."""
    all_resources = db.query_all("SELECT * FROM resources ORDER BY id ASC")
    interactions_map = behaviour_engine.get_user_interactions_map(user["user_id"]) if user else {}

    docs_tokens = [
        behaviour_engine.tokenize_tags(f"{r['tags']} {r['title']} {r['branch']}")
        for r in all_resources
    ]
    idf_map = _build_idf(docs_tokens)

    # Physical Books Available in Library
    physical_books = [
        _enrich_resource(r, interactions_map, reason=f"{r['stock_count']} in stock")
        for r in all_resources
        if r["type"] == "Book" and int(r["stock_count"] or 0) > 0
    ]

    # Guest / Logged-out Trending Feed (fast SQL + weighted rotation from top pool on F5 refresh)
    if not user:
        trending_pool = db.query_all(
            """
            SELECT * FROM resources
            ORDER BY (views + likes * 3) DESC
            LIMIT ?
            """,
            (max(limit * 3, 18),),
        )
        scored_trending = [
            ((int(r["views"] or 0) + int(r["likes"] or 0) * 3) / 100.0 + random.uniform(0.0, 0.5), r)
            for r in trending_pool
        ]
        trending = [item[1] for item in _weighted_sample_unique(scored_trending, limit)]
        trending_cards = [
            _enrich_resource(r, interactions_map, reason=f"{r['views']} views • {r['likes']} likes")
            for r in trending
        ]
        popular_pool = db.query_all(
            """
            SELECT * FROM resources
            WHERE branch IN ('CSE', 'AI-ML')
            ORDER BY (views + likes * 3) DESC
            LIMIT ?
            """,
            (max(limit * 3, 15),),
        )
        scored_cse = [
            ((int(r["views"] or 0) + int(r["likes"] or 0) * 3) / 100.0 + random.uniform(0.0, 0.5), r)
            for r in popular_pool
        ]
        popular_cse = [item[1] for item in _weighted_sample_unique(scored_cse, limit)]
        popular_cse_cards = [
            _enrich_resource(r, interactions_map, reason=f"Top in {r['branch']}")
            for r in popular_cse
        ]
        return {
            "is_personalized": False,
            "recommended_heading": "Trending Resources Across CodexLibra",
            "recommended": trending_cards,
            "because_title": None,
            "because_items": [],
            "continue_learning": [],
            "trending_branch_heading": "Popular in CSE & AI-ML",
            "trending_in_branch": popular_cse_cards,
            "learning_path_heading": "Sample B.Tech Adaptive Learning Path (Beginner -> Advanced)",
            "learning_path": get_adaptive_learning_path("CSE", 3, interactions_map),
            "physical_books": physical_books,
            "target_job_guide": get_target_job_subjects("CSE", "Software Developer (SDE)"),
        }

    # Logged-in Fast SQL Pre-filter + Weighted Scoring + Slight Randomization:
    # Score = (Branch/Sem/TargetJob Match * 30%) + (TF-IDF Tag Similarity * 35%) + (Bookmarks/Likes Affinity * 25%) + (Diversity/Freshness Boost * 10%)
    uid = user["user_id"]
    u_branch = (user.get("branch") or "CSE").upper()
    u_level = user.get("course_level") or "BTech"
    u_sem = _parse_sem(user.get("semester"))
    u_target_job = user.get("target_job") or ""
    target_guide = get_target_job_subjects(u_branch, u_target_job)
    target_keywords = set()
    for subj in target_guide["subjects"]:
        target_keywords.update(behaviour_engine.tokenize_tags(f"{subj['name']} {subj['query']}"))
    related_branches = RELATED_BRANCHES.get(u_branch, set())

    profile = behaviour_engine.get_user_interest_profile(uid)
    user_tag_weights = dict(profile.get("tag_weights", {}))
    for kw in target_keywords:
        user_tag_weights[kw] = user_tag_weights.get(kw, 0.0) + 1.5
    if not user_tag_weights:
        user_tag_weights = {u_branch.lower(): 2.0, u_level.lower(): 1.5}

    affinity_tags = Counter()
    for res in all_resources:
        inter = interactions_map.get(res["id"], {})
        if inter.get("is_bookmarked") or inter.get("is_liked"):
            for tok in behaviour_engine.tokenize_tags(res["tags"]):
                affinity_tags[tok] += 1.5 if inter.get("is_bookmarked") else 1.0

    max_views = max((int(r["views"] or 0) for r in all_resources), default=1) or 1
    max_id = max((int(r["id"] or 1) for r in all_resources), default=1) or 1

    scored_items = []
    for idx, res in enumerate(all_resources):
        res_tokens = docs_tokens[idx]

        # 1. Branch/Sem/TargetJob Match (0..1) -> 30%
        branch_score = 1.0 if res["branch"] == u_branch else (0.55 if res["branch"] in related_branches else 0.1)
        res_sem = int(res["semester"] or 0)
        sem_score = 1.0 / (1.0 + abs(res_sem - u_sem)) if (u_sem > 0 and res_sem > 0) else 0.55
        level_score = 1.0 if res["course_level"] == u_level else 0.35
        job_match = 1.0 if any(kw in res_tokens for kw in target_keywords) else 0.2
        branch_sem_match = (branch_score * 0.40) + (sem_score * 0.25) + (level_score * 0.15) + (job_match * 0.20)

        # 2. TF-IDF Tag Similarity (0..1) -> 35%
        tfidf_sim = _cosine_tfidf(user_tag_weights, res_tokens, idf_map)

        # 3. Bookmarks/Likes Affinity (0..1) -> 25%
        personal_aff = _cosine_tfidf(affinity_tags, res_tokens, idf_map) if affinity_tags else 0.0
        global_like_ratio = min(1.0, int(res["likes"] or 0) / 100.0)
        affinity_score = min(1.0, (personal_aff * 0.70) + (global_like_ratio * 0.30))

        # 4. Diversity / Freshness Boost + slight refresh rotation -> 10%
        inter = interactions_map.get(res["id"], {})
        unseen_bonus = 1.0 if inter.get("completion_pct", 0) == 0 else 0.25
        freshness = int(res["id"]) / float(max_id)
        pop_norm = int(res["views"] or 0) / float(max_views)
        diversity_freshness = (unseen_bonus * 0.55) + (freshness * 0.25) + (pop_norm * 0.20)

        total_score = (
            (branch_sem_match * 0.30)
            + (tfidf_sim * 0.35)
            + (affinity_score * 0.25)
            + (diversity_freshness * 0.10)
        )
        # Slight jitter so every refresh rotates equally relevant recommendations
        sort_score = total_score + random.uniform(0.0, 0.08)

        if res["branch"] == u_branch and job_match >= 1.0:
            reason = "Curated for your branch & goal"
        elif res["branch"] == u_branch:
            reason = "Core Syllabus"
        elif res["course_level"] == u_level:
            reason = "Top Pick"
        else:
            reason = "Recommended Pick"

        scored_items.append((sort_score, _enrich_resource(res, interactions_map, reason=reason)))

    scored_items.sort(key=lambda item: (-item[0], -item[1]["likes"]))
    top_pool = scored_items[:min(len(scored_items), max(limit * 2, limit))]
    recommended = [item[1] for item in _weighted_sample_unique(top_pool, limit)]

    # Because You Viewed
    because_title, because_items = get_because_you_viewed(uid, all_resources, idf_map, interactions_map, limit=4)

    # Continue Learning / Recently Viewed
    continue_rows = behaviour_engine.get_continue_learning(uid, limit=6)
    continue_cards = [
        _enrich_resource(r, interactions_map, reason=f"{int(r['completion_pct'] or 0)}% Complete")
        for r in continue_rows
    ]

    # Trending in User's Branch (indexed SQL query + weighted rotation)
    branch_pool = db.query_all(
        "SELECT * FROM resources WHERE branch = ? ORDER BY (views + likes * 3) DESC LIMIT ?",
        (u_branch, max(limit * 2, 12)),
    )
    scored_branch = [
        ((int(r["views"] or 0) + int(r["likes"] or 0) * 3) / 100.0 + random.uniform(0.0, 0.5), r)
        for r in branch_pool
    ]
    branch_rows = [item[1] for item in _weighted_sample_unique(scored_branch, limit)]
    trending_branch = [
        _enrich_resource(r, interactions_map, reason=f"{r['views']} views in {u_branch}")
        for r in branch_rows
    ]

    return {
        "is_personalized": True,
        "recommended_heading": "Recommended for You",
        "recommended": recommended,
        "because_title": because_title,
        "because_items": because_items,
        "continue_learning": continue_cards,
        "trending_branch_heading": f"Trending in {u_branch}",
        "trending_in_branch": trending_branch,
        "learning_path_heading": f"Adaptive {u_branch} Semester {u_sem or 1} Learning Path (Beginner -> Advanced)",
        "learning_path": get_adaptive_learning_path(u_branch, u_sem or 1, interactions_map),
        "physical_books": physical_books,
        "target_job_guide": target_guide,
    }
