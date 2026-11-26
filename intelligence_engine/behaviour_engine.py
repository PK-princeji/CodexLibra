"""Behaviour Engine: tracks clicks, searches, bookmarks, likes, and completion percentages."""

from collections import Counter
import json
import re
import config
import db

VALID_ACTIONS = ("view", "bookmark", "like", "search", "complete", "issue")
ACTION_WEIGHTS = {
    "view": 1.5,
    "search": 2.0,
    "bookmark": 3.5,
    "like": 3.0,
    "complete": 4.0,
    "issue": 3.5,
}


def tokenize_tags(text):
    """Extract normalized lowercase tokens from comma-separated tags or text."""
    return [t for t in re.findall(r"[a-z0-9.+-]+", (text or "").lower()) if len(t) >= 2]


def _ensure_interaction_row(user_id, resource_id):
    existing = db.query_one(
        "SELECT id, is_bookmarked, is_liked, completion_pct FROM resource_interactions WHERE user_id = ? AND resource_id = ?",
        (user_id, resource_id),
    )
    if existing:
        return existing
    row_id = db.execute_db(
        "INSERT INTO resource_interactions (user_id, resource_id, is_bookmarked, is_liked, completion_pct) VALUES (?, ?, 0, 0, 0)",
        (user_id, resource_id),
    )
    return {"id": row_id, "is_bookmarked": 0, "is_liked": 0, "completion_pct": 0}


def update_user_interest_profile(user_id):
    """Recompute and persist dynamic interest weights (tags, branches, difficulties) in users.interest_profile."""
    if not user_id:
        return {}

    acts = db.query_all(
        """
        SELECT ua.action_type, ua.resource_id, ua.search_query, ua.completion_pct,
               r.tags, r.branch, r.difficulty, r.type, r.title
        FROM user_activity ua
        LEFT JOIN resources r ON r.id = ua.resource_id
        WHERE ua.user_id = ?
        ORDER BY ua.id DESC
        LIMIT 60
        """,
        (user_id,),
    )

    tag_weights = Counter()
    branch_weights = Counter()
    diff_weights = Counter()

    for idx, act in enumerate(acts):
        # Recent actions carry slightly higher decay weight
        recency_factor = max(0.4, 1.0 - (idx * 0.015))
        weight = ACTION_WEIGHTS.get(act["action_type"], 1.0) * recency_factor

        if act.get("tags") or act.get("title"):
            for tok in tokenize_tags(f"{act.get('tags', '')} {act.get('title', '')}"):
                tag_weights[tok] += round(weight, 2)
        if act.get("search_query"):
            for tok in tokenize_tags(act["search_query"]):
                tag_weights[tok] += round(weight * 1.1, 2)
        if act.get("branch"):
            branch_weights[act["branch"]] += round(weight, 2)
        if act.get("difficulty"):
            diff_weights[act["difficulty"]] += round(weight, 2)

    profile = {
        "tag_weights": dict(tag_weights.most_common(40)),
        "branch_weights": dict(branch_weights.most_common(10)),
        "difficulty_weights": dict(diff_weights.most_common(5)),
    }
    db.execute_db(
        "UPDATE users SET interest_profile = ? WHERE user_id = ?",
        (json.dumps(profile), user_id),
    )
    return profile


def get_user_interest_profile(user_id):
    """Load persisted dynamic interest profile JSON for a user."""
    if not user_id:
        return {"tag_weights": {}, "branch_weights": {}, "difficulty_weights": {}}
    row = db.query_one("SELECT interest_profile FROM users WHERE user_id = ?", (user_id,))
    if not row or not row.get("interest_profile"):
        return {"tag_weights": {}, "branch_weights": {}, "difficulty_weights": {}}
    try:
        parsed = json.loads(row["interest_profile"])
        if isinstance(parsed, dict):
            return {
                "tag_weights": parsed.get("tag_weights", {}),
                "branch_weights": parsed.get("branch_weights", {}),
                "difficulty_weights": parsed.get("difficulty_weights", {}),
            }
    except (ValueError, TypeError):
        pass
    return {"tag_weights": {}, "branch_weights": {}, "difficulty_weights": {}}


def get_user_interactions_map(user_id):
    """Return {resource_id: {'is_bookmarked': bool, 'is_liked': bool, 'completion_pct': int}}."""
    if not user_id:
        return {}
    rows = db.query_all(
        "SELECT resource_id, is_bookmarked, is_liked, completion_pct FROM resource_interactions WHERE user_id = ?",
        (user_id,),
    )
    return {
        r["resource_id"]: {
            "is_bookmarked": bool(r["is_bookmarked"]),
            "is_liked": bool(r["is_liked"]),
            "completion_pct": int(r["completion_pct"] or 0),
        }
        for r in rows
    }


def track_event(user_id, action_type, resource_id=None, search_query="", completion_pct=0):
    """Track user behaviour, update counters/interactions, and refresh dynamic interest profile."""
    if action_type not in VALID_ACTIONS:
        return {"ok": False, "error": "Invalid action_type."}

    clean_query = (search_query or "").strip()[:255]
    pct = max(0, min(100, int(completion_pct or 0)))

    res_row = None
    if resource_id is not None:
        res_row = db.query_one("SELECT id, title, views, likes FROM resources WHERE id = ?", (resource_id,))
        if not res_row:
            return {"ok": False, "error": "Resource not found."}

    if action_type in ("view", "bookmark", "like", "complete", "issue") and not res_row:
        return {"ok": False, "error": "Valid resource_id is required."}
    if action_type == "search" and not clean_query:
        return {"ok": False, "error": "search_query is required."}

    now_ist = config.now_ist_display()
    result_state = {}
    if user_id and res_row:
        inter = _ensure_interaction_row(user_id, res_row["id"])
        if action_type == "view":
            new_pct = max(int(inter["completion_pct"] or 0), pct or 25)
            db.execute_db(
                "UPDATE resource_interactions SET completion_pct = ?, last_viewed_at = ? WHERE id = ?",
                (new_pct, now_ist, inter["id"]),
            )
            db.execute_db("UPDATE resources SET views = views + 1 WHERE id = ?", (res_row["id"],))
            result_state = {"views": res_row["views"] + 1, "completion_pct": new_pct}
        elif action_type == "complete":
            new_pct = pct if pct > 0 else 100
            db.execute_db(
                "UPDATE resource_interactions SET completion_pct = ?, last_viewed_at = ? WHERE id = ?",
                (new_pct, now_ist, inter["id"]),
            )
            result_state = {"completion_pct": new_pct}
        elif action_type == "bookmark":
            new_val = 0 if inter["is_bookmarked"] else 1
            db.execute_db("UPDATE resource_interactions SET is_bookmarked = ? WHERE id = ?", (new_val, inter["id"]))
            result_state = {"bookmarked": bool(new_val)}
        elif action_type == "like":
            new_val = 0 if inter["is_liked"] else 1
            delta = 1 if new_val else -1
            db.execute_db("UPDATE resource_interactions SET is_liked = ? WHERE id = ?", (new_val, inter["id"]))
            db.execute_db(
                "UPDATE resources SET likes = CASE WHEN likes + ? < 0 THEN 0 ELSE likes + ? END WHERE id = ?",
                (delta, delta, res_row["id"]),
            )
            result_state = {"liked": bool(new_val), "likes": max(0, res_row["likes"] + delta)}
    elif res_row and action_type == "view":
        db.execute_db("UPDATE resources SET views = views + 1 WHERE id = ?", (res_row["id"],))
        result_state = {"views": res_row["views"] + 1}

    act_id = None
    if user_id:
        act_id = db.execute_db(
            "INSERT INTO user_activity (user_id, resource_id, action_type, search_query, completion_pct, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, res_row["id"] if res_row else None, action_type, clean_query, pct, now_ist),
        )
        update_user_interest_profile(user_id)

    return {"ok": True, "activity_id": act_id, **result_state}


def get_continue_learning(user_id, limit=6):
    """Fetch recently viewed / in-progress resources for Continue Learning row."""
    if not user_id:
        return []
    return db.query_all(
        """
        SELECT r.*, ri.completion_pct, ri.is_bookmarked, ri.is_liked, ri.last_viewed_at
        FROM resource_interactions ri
        JOIN resources r ON r.id = ri.resource_id
        WHERE ri.user_id = ? AND ri.completion_pct > 0
        ORDER BY ri.last_viewed_at DESC, ri.id DESC
        LIMIT ?
        """,
        (user_id, limit),
    )
