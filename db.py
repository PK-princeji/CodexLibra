import sqlite3
import pymysql
from werkzeug.security import generate_password_hash
import config
import seed_data

DEFAULT_BOOKS = [
    {
        "title": "Programming in ANSI C & Python",
        "author": "E. Balagurusamy",
        "subject": "Computer Science",
        "available_copies": 5,
        "preview_text": (
            "Chapter 1: Getting Started with Programming\n\n"
            "Covers variables, control flow, arrays, pointers, functions, OOP, "
            "file handling, and structured problem solving."
        ),
    },
    {
        "title": "Introduction to Algorithms (CLRS)",
        "author": "Thomas H. Cormen",
        "subject": "Computer Science",
        "available_copies": 3,
        "preview_text": (
            "Chapter 1: The Role of Algorithms in Computing\n\n"
            "Asymptotic complexity, divide-and-conquer, Master Theorem, dynamic programming, "
            "greedy algorithms, and graph shortest paths."
        ),
    },
    {
        "title": "Optics & Engineering Physics",
        "author": "Ajoy Ghatak",
        "subject": "Physics",
        "available_copies": 2,
        "preview_text": (
            "Chapter 1: Wave Optics & Quantum Mechanics\n\n"
            "Interference, diffraction, lasers, optical fibers, and "
            "Schrodinger's wave equation for engineering students."
        ),
    },
    {
        "title": "Data Structures & Algorithms Made Easy",
        "author": "Narasimha Karumanchi",
        "subject": "Computer Science",
        "available_copies": 4,
        "preview_text": (
            "Chapter 1: Asymptotic Analysis & Recursion\n\n"
            "Arrays, linked lists, stacks, queues, trees, graphs, and dynamic programming "
            "with step-by-step complexity analysis."
        ),
    },
    {
        "title": "Digital Logic & Computer Design",
        "author": "M. Morris Mano",
        "subject": "Electronics",
        "available_copies": 3,
        "preview_text": (
            "Chapter 1: Boolean Algebra & Logic Gates\n\n"
            "Number systems, Karnaugh maps, combinational circuits, flip-flops, counters, "
            "and sequential logic design fundamentals."
        ),
    },
    {
        "title": "Higher Engineering Mathematics",
        "author": "B.S. Grewal",
        "subject": "Mathematics",
        "available_copies": 6,
        "preview_text": (
            "Chapter 1: Differential Calculus & Matrices\n\n"
            "Linear algebra, eigenvalues, partial differentiation, Laplace "
            "transforms, and vector calculus with solved examples."
        ),
    },
]

DEFAULT_CHAT_MESSAGES = [
    {
        "masked_alias": "CodexLibra_Guide",
        "branch_code": "GEN",
        "message": "Welcome to CodexLibra AI Study Assistant! Ask about DSA, OS, DBMS, ML, Web Dev, SSC/RRB JE, or GATE PYQs.",
    },
]

MYSQL_DDL = [
    """
    CREATE TABLE IF NOT EXISTS users (
        user_id INT AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(100) NOT NULL UNIQUE,
        email VARCHAR(150) NOT NULL DEFAULT '',
        mobile VARCHAR(25) NOT NULL DEFAULT '',
        full_name VARCHAR(150) NOT NULL,
        registration_number VARCHAR(60) NOT NULL DEFAULT '',
        college_name VARCHAR(180) NOT NULL DEFAULT '',
        batch_year VARCHAR(30) NOT NULL DEFAULT '',
        password_hash VARCHAR(255) NOT NULL,
        role VARCHAR(20) NOT NULL DEFAULT 'student',
        course_level VARCHAR(30) NOT NULL DEFAULT 'BTech',
        branch VARCHAR(30) NOT NULL DEFAULT 'CSE',
        semester VARCHAR(20) NOT NULL DEFAULT '1',
        target_job VARCHAR(100) NOT NULL DEFAULT 'Software Developer (SDE)',
        is_verified TINYINT(1) NOT NULL DEFAULT 1,
        is_active TINYINT(1) NOT NULL DEFAULT 1,
        interest_profile TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS otp_verifications (
        id INT AUTO_INCREMENT PRIMARY KEY,
        email VARCHAR(150) NOT NULL,
        otp_code VARCHAR(10) NOT NULL,
        purpose VARCHAR(20) NOT NULL,
        expires_at BIGINT NOT NULL,
        used TINYINT(1) NOT NULL DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_otp_email_purpose (email, purpose)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS branches (
        branch_id INT AUTO_INCREMENT PRIMARY KEY,
        code VARCHAR(20) NOT NULL UNIQUE,
        name VARCHAR(150) NOT NULL,
        description TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS subjects (
        subject_id INT AUTO_INCREMENT PRIMARY KEY,
        branch_id INT NOT NULL,
        code VARCHAR(30) NOT NULL,
        name VARCHAR(150) NOT NULL,
        level_focus VARCHAR(60) NOT NULL DEFAULT 'Diploma / BTech / GATE',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_subject_branch_name (branch_id, name),
        FOREIGN KEY (branch_id) REFERENCES branches(branch_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS resources (
        id INT AUTO_INCREMENT PRIMARY KEY,
        title VARCHAR(255) NOT NULL UNIQUE,
        description TEXT NOT NULL,
        type VARCHAR(30) NOT NULL,
        course_level VARCHAR(20) NOT NULL DEFAULT 'BTech',
        branch VARCHAR(30) NOT NULL DEFAULT 'CSE',
        semester INT NOT NULL DEFAULT 0,
        difficulty VARCHAR(20) NOT NULL DEFAULT 'Beginner',
        tags TEXT NOT NULL,
        source_platform VARCHAR(100) NOT NULL DEFAULT 'CodexLibra',
        author_or_faculty VARCHAR(150) NOT NULL DEFAULT '',
        url VARCHAR(500) NOT NULL DEFAULT '',
        stock_count INT NOT NULL DEFAULT 0,
        views INT NOT NULL DEFAULT 0,
        likes INT NOT NULL DEFAULT 0,
        full_content MEDIUMTEXT NOT NULL,
        uploaded_by INT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        CHECK (type IN ('Book', 'E-Book', 'Video', 'Notes', 'PYQ', 'Practical Manual')),
        CHECK (difficulty IN ('Beginner', 'Intermediate', 'Advanced')),
        FOREIGN KEY (uploaded_by) REFERENCES users(user_id) ON DELETE SET NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS resource_interactions (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        resource_id INT NOT NULL,
        is_bookmarked TINYINT(1) NOT NULL DEFAULT 0,
        is_liked TINYINT(1) NOT NULL DEFAULT 0,
        completion_pct INT NOT NULL DEFAULT 0,
        last_viewed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_user_res_inter (user_id, resource_id),
        FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
        FOREIGN KEY (resource_id) REFERENCES resources(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS user_activity (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        resource_id INT NULL,
        action_type VARCHAR(30) NOT NULL,
        search_query VARCHAR(255) NOT NULL DEFAULT '',
        completion_pct INT NOT NULL DEFAULT 0,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        CHECK (action_type IN ('view', 'bookmark', 'like', 'search', 'complete', 'issue')),
        FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS study_materials (
        material_id INT AUTO_INCREMENT PRIMARY KEY,
        branch_id INT NOT NULL,
        subject_id INT NOT NULL,
        title VARCHAR(255) NOT NULL,
        material_type VARCHAR(30) NOT NULL,
        level VARCHAR(20) NOT NULL,
        semester VARCHAR(20) NOT NULL DEFAULT 'All',
        source_platform VARCHAR(80) NOT NULL,
        author_or_faculty VARCHAR(150) NOT NULL DEFAULT '',
        resource_url VARCHAR(500) NOT NULL,
        summary_notes TEXT NOT NULL,
        uploaded_by INT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (branch_id) REFERENCES branches(branch_id) ON DELETE CASCADE,
        FOREIGN KEY (subject_id) REFERENCES subjects(subject_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS bookmarks (
        bookmark_id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        material_id INT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_user_material (user_id, material_id),
        FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS chat_history (
        chat_id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NULL,
        masked_alias VARCHAR(100) NOT NULL,
        branch_code VARCHAR(20) NOT NULL DEFAULT 'GEN',
        message TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS books (
        book_id INT AUTO_INCREMENT PRIMARY KEY,
        title VARCHAR(200) NOT NULL,
        author VARCHAR(150) NOT NULL,
        subject VARCHAR(100) NOT NULL,
        available_copies INT NOT NULL DEFAULT 0,
        preview_text TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS issued_books (
        issue_id INT AUTO_INCREMENT PRIMARY KEY,
        book_id INT NOT NULL,
        resource_id INT NULL,
        user_id INT NOT NULL,
        status VARCHAR(30) NOT NULL DEFAULT 'pending',
        requested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        issued_at TIMESTAMP NULL DEFAULT NULL,
        returned_at TIMESTAMP NULL DEFAULT NULL,
        FOREIGN KEY (book_id) REFERENCES books(book_id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS learning_resources (
        resource_id INT AUTO_INCREMENT PRIMARY KEY,
        title VARCHAR(200) NOT NULL,
        subject VARCHAR(100) NOT NULL,
        video_url VARCHAR(500) NOT NULL DEFAULT '',
        notes_content TEXT NOT NULL,
        uploaded_by INT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS branch_messages (
        id INT AUTO_INCREMENT PRIMARY KEY,
        sender_id INT NOT NULL,
        sender_name VARCHAR(150) NOT NULL,
        sender_role VARCHAR(20) NOT NULL DEFAULT 'student',
        sender_reg_no VARCHAR(60) NOT NULL DEFAULT '',
        target_branch VARCHAR(30) NOT NULL DEFAULT 'ALL',
        target_semester INT NOT NULL DEFAULT 0,
        message_text TEXT NOT NULL,
        attachment_url VARCHAR(500) NOT NULL DEFAULT '',
        attachment_title VARCHAR(255) NOT NULL DEFAULT '',
        is_pinned TINYINT(1) NOT NULL DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_branch_messages_branch_created (target_branch, created_at),
        FOREIGN KEY (sender_id) REFERENCES users(user_id) ON DELETE CASCADE
    )
    """,
]

SQLITE_DDL = [
    """
    CREATE TABLE IF NOT EXISTS users (
        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL DEFAULT '',
        mobile TEXT NOT NULL DEFAULT '',
        full_name TEXT NOT NULL,
        registration_number TEXT NOT NULL DEFAULT '',
        college_name TEXT NOT NULL DEFAULT '',
        batch_year TEXT NOT NULL DEFAULT '',
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'student',
        course_level TEXT NOT NULL DEFAULT 'BTech',
        branch TEXT NOT NULL DEFAULT 'CSE',
        semester TEXT NOT NULL DEFAULT '1',
        target_job TEXT NOT NULL DEFAULT 'Software Developer (SDE)',
        is_verified INTEGER NOT NULL DEFAULT 1,
        is_active INTEGER NOT NULL DEFAULT 1,
        interest_profile TEXT NOT NULL DEFAULT '{}',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS otp_verifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL,
        otp_code TEXT NOT NULL,
        purpose TEXT NOT NULL CHECK (purpose IN ('signup', 'reset')),
        expires_at INTEGER NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS branches (
        branch_id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS subjects (
        subject_id INTEGER PRIMARY KEY AUTOINCREMENT,
        branch_id INTEGER NOT NULL,
        code TEXT NOT NULL,
        name TEXT NOT NULL,
        level_focus TEXT NOT NULL DEFAULT 'Diploma / BTech / GATE',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE (branch_id, name),
        FOREIGN KEY (branch_id) REFERENCES branches(branch_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS resources (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL,
        type TEXT NOT NULL CHECK (type IN ('Book', 'E-Book', 'Video', 'Notes', 'PYQ', 'Practical Manual')),
        course_level TEXT NOT NULL DEFAULT 'BTech',
        branch TEXT NOT NULL DEFAULT 'CSE',
        semester INTEGER NOT NULL DEFAULT 0,
        difficulty TEXT NOT NULL DEFAULT 'Beginner' CHECK (difficulty IN ('Beginner', 'Intermediate', 'Advanced')),
        tags TEXT NOT NULL DEFAULT '',
        source_platform TEXT NOT NULL DEFAULT 'CodexLibra',
        author_or_faculty TEXT NOT NULL DEFAULT '',
        url TEXT NOT NULL DEFAULT '',
        stock_count INTEGER NOT NULL DEFAULT 0,
        views INTEGER NOT NULL DEFAULT 0,
        likes INTEGER NOT NULL DEFAULT 0,
        full_content TEXT NOT NULL DEFAULT '',
        uploaded_by INTEGER NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (uploaded_by) REFERENCES users(user_id) ON DELETE SET NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS resource_interactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        resource_id INTEGER NOT NULL,
        is_bookmarked INTEGER NOT NULL DEFAULT 0,
        is_liked INTEGER NOT NULL DEFAULT 0,
        completion_pct INTEGER NOT NULL DEFAULT 0,
        last_viewed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE (user_id, resource_id),
        FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
        FOREIGN KEY (resource_id) REFERENCES resources(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS user_activity (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        resource_id INTEGER NULL,
        action_type TEXT NOT NULL CHECK (action_type IN ('view', 'bookmark', 'like', 'search', 'complete', 'issue')),
        search_query TEXT NOT NULL DEFAULT '',
        completion_pct INTEGER NOT NULL DEFAULT 0,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS study_materials (
        material_id INTEGER PRIMARY KEY AUTOINCREMENT,
        branch_id INTEGER NOT NULL,
        subject_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        material_type TEXT NOT NULL,
        level TEXT NOT NULL,
        semester TEXT NOT NULL DEFAULT 'All',
        source_platform TEXT NOT NULL,
        author_or_faculty TEXT NOT NULL DEFAULT '',
        resource_url TEXT NOT NULL,
        summary_notes TEXT NOT NULL,
        uploaded_by INTEGER NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (branch_id) REFERENCES branches(branch_id) ON DELETE CASCADE,
        FOREIGN KEY (subject_id) REFERENCES subjects(subject_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS bookmarks (
        bookmark_id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        material_id INTEGER NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE (user_id, material_id),
        FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS chat_history (
        chat_id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NULL,
        masked_alias TEXT NOT NULL,
        branch_code TEXT NOT NULL DEFAULT 'GEN',
        message TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS books (
        book_id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        author TEXT NOT NULL,
        subject TEXT NOT NULL,
        available_copies INTEGER NOT NULL DEFAULT 0,
        preview_text TEXT NOT NULL DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS issued_books (
        issue_id INTEGER PRIMARY KEY AUTOINCREMENT,
        book_id INTEGER NOT NULL,
        resource_id INTEGER NULL,
        user_id INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        requested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        issued_at TIMESTAMP NULL,
        returned_at TIMESTAMP NULL,
        FOREIGN KEY (book_id) REFERENCES books(book_id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS learning_resources (
        resource_id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        subject TEXT NOT NULL,
        video_url TEXT NOT NULL DEFAULT '',
        notes_content TEXT NOT NULL DEFAULT '',
        uploaded_by INTEGER NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS branch_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender_id INTEGER NOT NULL,
        sender_name TEXT NOT NULL,
        sender_role TEXT NOT NULL DEFAULT 'student',
        sender_reg_no TEXT NOT NULL DEFAULT '',
        target_branch TEXT NOT NULL DEFAULT 'ALL',
        target_semester INTEGER NOT NULL DEFAULT 0,
        message_text TEXT NOT NULL,
        attachment_url TEXT NOT NULL DEFAULT '',
        attachment_title TEXT NOT NULL DEFAULT '',
        is_pinned INTEGER NOT NULL DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (sender_id) REFERENCES users(user_id) ON DELETE CASCADE
    )
    """,
]


def get_mysql_connection():
    """Return a PyMySQL connection using config.py credentials."""
    if not config.DB_USER:
        raise pymysql.MySQLError("DB_USER is not configured.")
    return pymysql.connect(
        host=config.DB_HOST,
        port=config.DB_PORT,
        user=config.DB_USER,
        password=config.DB_PASSWORD,
        database=config.DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        connect_timeout=1,
    )


def get_sqlite_connection():
    """Return a SQLite connection configured with dict-like Row factory."""
    conn = sqlite3.connect(config.SQLITE_DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _normalize_sem_digit(val):
    digits = "".join(c for c in str(val or "") if c.isdigit())
    return digits if digits in seed_data.VALID_SEMESTERS else "1"


def _migrate_sqlite_tables(conn):
    """Safely migrate existing SQLite tables without dropping smart_library.db."""
    # 1. Users table columns via PRAGMA table_info(users)
    user_cols = {row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
    if "email" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''")
    if "mobile" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN mobile TEXT NOT NULL DEFAULT ''")
    if "registration_number" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN registration_number TEXT NOT NULL DEFAULT ''")
    if "college_name" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN college_name TEXT NOT NULL DEFAULT ''")
    if "batch_year" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN batch_year TEXT NOT NULL DEFAULT ''")
    if "course_level" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN course_level TEXT NOT NULL DEFAULT 'BTech'")
    if "branch" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN branch TEXT NOT NULL DEFAULT 'CSE'")
    if "semester" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN semester TEXT NOT NULL DEFAULT '1'")
    if "target_job" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN target_job TEXT NOT NULL DEFAULT 'Software Developer (SDE)'")
    if "is_verified" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN is_verified INTEGER NOT NULL DEFAULT 1")
    if "is_active" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1")
    if "interest_profile" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN interest_profile TEXT NOT NULL DEFAULT '{}'")

    # Backfill email on existing accounts if username already looks like an email
    conn.execute("UPDATE users SET email = username WHERE (email IS NULL OR email = '') AND username LIKE '%@%'")

    # Performance & Uniqueness Indexes for fast O(1)/O(N) queries
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_reg_no_unique "
        "ON users(registration_number) WHERE registration_number != ''"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_resources_branch_sem_type ON resources(branch, semester, type)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_otp_email_purpose ON otp_verifications(email, purpose)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_user_activity_user ON user_activity(user_id, id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_branch_messages_branch_created ON branch_messages(target_branch, created_at)")

    # Ensure resources.full_content exists and migrate legacy dummy authors safely
    res_cols = {row["name"] for row in conn.execute("PRAGMA table_info(resources)").fetchall()}
    if "full_content" not in res_cols:
        conn.execute("ALTER TABLE resources ADD COLUMN full_content TEXT NOT NULL DEFAULT ''")

    author_fixes = [
        ("Prince Kumar", "E. Balagurusamy"),
        ("Rahul Verma", "Thomas H. Cormen"),
        ("Rahul", "Thomas H. Cormen"),
        ("Kumar Sir", "Ajoy Ghatak"),
    ]
    for old_auth, new_auth in author_fixes:
        conn.execute("UPDATE books SET author = ? WHERE author = ?", (new_auth, old_auth))
        conn.execute("UPDATE resources SET author_or_faculty = ? WHERE author_or_faculty = ?", (new_auth, old_auth))

    # Fix MERN textbook author to Vasan Subramanian (Pro MERN Stack, Apress)
    conn.execute("UPDATE books SET author = ? WHERE LOWER(title) LIKE '%mern%'", ("Vasan Subramanian",))
    conn.execute(
        "UPDATE resources SET author_or_faculty = ?, type = 'Book', url = '/books/2', stock_count = CASE WHEN stock_count > 0 THEN stock_count ELSE 3 END WHERE LOWER(title) LIKE '%mern%'",
        ("Vasan Subramanian (Pro MERN Stack, Apress)",),
    )

    # Deduplicate legacy resources cleanly and preserve user interactions/activity/issues
    duplicate_remap = {
        "Python Programming & Problem Solving": "Programming in ANSI C & Python Fundamentals",
        "Engineering Physics & Wave Optics": "Optics & Engineering Physics",
        "Operating Systems Concepts & Kernel Design (NPTEL)": "Operating System Concepts & Kernel Design (Silberschatz / NPTEL)",
        "Database Management Systems (SWAYAM / NPTEL Full Course)": "Database Management Systems (Elmasri & Navathe / SWAYAM)",
        "Computer Networks — TCP/IP, Routing & Congestion Control": "Computer Networks — TCP/IP, Routing & Congestion Control (Tanenbaum)",
        "Engineering Thermodynamics (NPTEL Video Series)": "Engineering Thermodynamics (P.K. Nag / NPTEL Video Series)",
        "Thermodynamics Laws, Cycles & Entropy GATE Notes": "Thermodynamics Laws, Cycles & Entropy GATE Notes (P.K. Nag)",
        "Strength of Materials — Stress, Bending & Torsion (NPTEL)": "Strength of Materials — Stress, Bending & Torsion (R.K. Bansal / NPTEL)",
        "Fluid Mechanics & Hydraulic Machines (SSC JE / PSU Guide)": "Fluid Mechanics & Hydraulic Machines (R.K. Bansal / SSC JE Guide)",
        "Signals & Systems — Fourier, Laplace & Z-Transform Notes": "Signals & Systems — Fourier, Laplace & Z-Transform (Oppenheim)",
        "OpenStax Calculus Volume 1 (Limits & Derivatives)": "OpenStax Calculus Volume 1 (Limits, Derivatives & Integrals)",
    }
    for old_title, new_title in duplicate_remap.items():
        old_row = conn.execute("SELECT id, views, likes FROM resources WHERE title = ?", (old_title,)).fetchone()
        new_row = conn.execute("SELECT id, views, likes FROM resources WHERE title = ?", (new_title,)).fetchone()
        if old_row and new_row and old_row["id"] != new_row["id"]:
            old_id, new_id = old_row["id"], new_row["id"]
            conn.execute(
                "UPDATE resources SET views = MAX(views, ?), likes = MAX(likes, ?) WHERE id = ?",
                (old_row["views"], old_row["likes"], new_id),
            )
            for inter in conn.execute("SELECT * FROM resource_interactions WHERE resource_id = ?", (old_id,)).fetchall():
                has_new = conn.execute(
                    "SELECT id FROM resource_interactions WHERE user_id = ? AND resource_id = ?",
                    (inter["user_id"], new_id),
                ).fetchone()
                if not has_new:
                    conn.execute("UPDATE resource_interactions SET resource_id = ? WHERE id = ?", (new_id, inter["id"]))
                else:
                    conn.execute(
                        "UPDATE resource_interactions SET is_bookmarked = MAX(is_bookmarked, ?), is_liked = MAX(is_liked, ?), completion_pct = MAX(completion_pct, ?) WHERE id = ?",
                        (inter["is_bookmarked"], inter["is_liked"], inter["completion_pct"], has_new["id"]),
                    )
                    conn.execute("DELETE FROM resource_interactions WHERE id = ?", (inter["id"],))
            conn.execute("UPDATE user_activity SET resource_id = ? WHERE resource_id = ?", (new_id, old_id))
            conn.execute("UPDATE issued_books SET resource_id = ? WHERE resource_id = ?", (new_id, old_id))
            conn.execute("DELETE FROM resources WHERE id = ?", (old_id,))
        elif old_row and not new_row:
            conn.execute("UPDATE resources SET title = ? WHERE id = ?", (new_title, old_row["id"]))

    # Remove any accidental exact title duplicates keeping lowest id, then enforce UNIQUE index
    conn.execute(
        "DELETE FROM resources WHERE id NOT IN (SELECT MIN(id) FROM resources GROUP BY LOWER(title))"
    )
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_resources_title_unique ON resources(title)")

    # Migrate legacy UTC SQLite timestamps to clean IST format ('DD MMM YYYY, hh:mm AM/PM IST')
    ist_migrations = [
        ("branch_messages", "id", ["created_at"]),
        ("issued_books", "issue_id", ["requested_at", "issued_at", "returned_at"]),
        ("user_activity", "id", ["timestamp"]),
        ("chat_history", "chat_id", ["created_at"]),
        ("resource_interactions", "id", ["last_viewed_at"]),
    ]
    for table, pk_col, cols in ist_migrations:
        for col in cols:
            rows = conn.execute(
                f"SELECT {pk_col} AS pk, {col} AS val FROM {table} WHERE {col} IS NOT NULL AND {col} != '' AND {col} NOT LIKE '%IST'"
            ).fetchall()
            for r in rows:
                conn.execute(f"UPDATE {table} SET {col} = ? WHERE {pk_col} = ?", (config.format_ist_timestamp(r["val"]), r["pk"]))

    # Normalize legacy '1st'..'8th' semester labels on users to '1'..'8'
    for row in conn.execute("SELECT user_id, semester FROM users").fetchall():
        norm_sem = _normalize_sem_digit(row["semester"])
        if row["semester"] != norm_sem:
            conn.execute("UPDATE users SET semester = ? WHERE user_id = ?", (norm_sem, row["user_id"]))

    # 2. Books table columns
    book_cols = {row["name"] for row in conn.execute("PRAGMA table_info(books)").fetchall()}
    if "preview_text" not in book_cols:
        conn.execute("ALTER TABLE books ADD COLUMN preview_text TEXT NOT NULL DEFAULT ''")
    if "created_at" not in book_cols:
        conn.execute("ALTER TABLE books ADD COLUMN created_at TEXT")
        conn.execute("UPDATE books SET created_at = CURRENT_TIMESTAMP WHERE created_at IS NULL")

    # 3. issued_books optional resource_id column
    issue_cols = {row["name"] for row in conn.execute("PRAGMA table_info(issued_books)").fetchall()}
    if "resource_id" not in issue_cols:
        conn.execute("ALTER TABLE issued_books ADD COLUMN resource_id INTEGER NULL")

    # 4. study_materials semester column
    mat_cols = {row["name"] for row in conn.execute("PRAGMA table_info(study_materials)").fetchall()}
    if "semester" not in mat_cols:
        conn.execute("ALTER TABLE study_materials ADD COLUMN semester TEXT NOT NULL DEFAULT 'All'")

    # 5. Safely upgrade user_activity table to support completion_pct + new action_types
    act_cols = {row["name"] for row in conn.execute("PRAGMA table_info(user_activity)").fetchall()}
    if "completion_pct" not in act_cols:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute(
            """
            CREATE TABLE user_activity_upgraded (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                resource_id INTEGER NULL,
                action_type TEXT NOT NULL CHECK (action_type IN ('view', 'bookmark', 'like', 'search', 'complete', 'issue')),
                search_query TEXT NOT NULL DEFAULT '',
                completion_pct INTEGER NOT NULL DEFAULT 0,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            INSERT INTO user_activity_upgraded (id, user_id, resource_id, action_type, search_query, completion_pct, timestamp)
            SELECT id, user_id, resource_id, action_type, search_query, 0, timestamp
            FROM user_activity
            """
        )
        conn.execute("DROP TABLE user_activity")
        conn.execute("ALTER TABLE user_activity_upgraded RENAME TO user_activity")
        conn.execute("PRAGMA foreign_keys = ON")


def _migrate_mysql_tables(cursor):
    """Safely migrate existing MySQL tables without dropping data."""
    migrations = [
        ("users", "email", "ALTER TABLE users ADD COLUMN email VARCHAR(150) NOT NULL DEFAULT ''"),
        ("users", "mobile", "ALTER TABLE users ADD COLUMN mobile VARCHAR(25) NOT NULL DEFAULT ''"),
        ("users", "registration_number", "ALTER TABLE users ADD COLUMN registration_number VARCHAR(60) NOT NULL DEFAULT ''"),
        ("users", "college_name", "ALTER TABLE users ADD COLUMN college_name VARCHAR(180) NOT NULL DEFAULT ''"),
        ("users", "batch_year", "ALTER TABLE users ADD COLUMN batch_year VARCHAR(30) NOT NULL DEFAULT ''"),
        ("users", "course_level", "ALTER TABLE users ADD COLUMN course_level VARCHAR(30) NOT NULL DEFAULT 'BTech'"),
        ("users", "branch", "ALTER TABLE users ADD COLUMN branch VARCHAR(30) NOT NULL DEFAULT 'CSE'"),
        ("users", "semester", "ALTER TABLE users ADD COLUMN semester VARCHAR(20) NOT NULL DEFAULT '1'"),
        ("users", "target_job", "ALTER TABLE users ADD COLUMN target_job VARCHAR(100) NOT NULL DEFAULT 'Software Developer (SDE)'"),
        ("users", "is_verified", "ALTER TABLE users ADD COLUMN is_verified TINYINT(1) NOT NULL DEFAULT 1"),
        ("users", "is_active", "ALTER TABLE users ADD COLUMN is_active TINYINT(1) NOT NULL DEFAULT 1"),
        ("users", "interest_profile", "ALTER TABLE users ADD COLUMN interest_profile TEXT"),
        ("resources", "full_content", "ALTER TABLE resources ADD COLUMN full_content MEDIUMTEXT NOT NULL"),
        ("issued_books", "resource_id", "ALTER TABLE issued_books ADD COLUMN resource_id INT NULL"),
        ("study_materials", "semester", "ALTER TABLE study_materials ADD COLUMN semester VARCHAR(20) NOT NULL DEFAULT 'All'"),
        ("user_activity", "completion_pct", "ALTER TABLE user_activity ADD COLUMN completion_pct INT NOT NULL DEFAULT 0"),
    ]
    for table, col, ddl in migrations:
        cursor.execute(f"SHOW COLUMNS FROM {table} LIKE %s", (col,))
        if not cursor.fetchone():
            cursor.execute(ddl)
    cursor.execute("SHOW INDEX FROM resources WHERE Key_name = 'idx_resources_branch_sem_type'")
    if not cursor.fetchone():
        cursor.execute("CREATE INDEX idx_resources_branch_sem_type ON resources(branch, semester, type)")


def _seed_codex_catalog(exec_fn, fetch_one_fn, fetch_all_fn):
    """Idempotently seed branches, subjects, unified CodexLibra resources, and chat."""
    existing_branches = {r["code"] for r in fetch_all_fn("SELECT code FROM branches")}
    for code, name, desc in seed_data.BRANCHES:
        if code not in existing_branches:
            exec_fn("INSERT INTO branches (code, name, description) VALUES (?, ?, ?)", (code, name, desc))

    branch_map = {r["code"]: r["branch_id"] for r in fetch_all_fn("SELECT branch_id, code FROM branches")}
    existing_subjects = {(r["branch_id"], r["name"]) for r in fetch_all_fn("SELECT branch_id, name FROM subjects")}
    for b_code, s_code, s_name, level_focus in seed_data.SUBJECTS:
        b_id = branch_map.get(b_code)
        if b_id and (b_id, s_name) not in existing_subjects:
            exec_fn(
                "INSERT INTO subjects (branch_id, code, name, level_focus) VALUES (?, ?, ?, ?)",
                (b_id, s_code, s_name, level_focus),
            )

    admin_row = fetch_one_fn("SELECT user_id FROM users WHERE role = ? LIMIT 1", ("admin",))
    admin_id = admin_row["user_id"] if admin_row else None

    existing_rows = fetch_all_fn("SELECT id, title, full_content FROM resources")
    existing_by_title = {r["title"]: r for r in existing_rows}
    for item in seed_data.CODEX_RESOURCES:
        rich_notes = seed_data.build_detailed_full_content(item)
        existing_rec = existing_by_title.get(item["title"])
        if not existing_rec:
            exec_fn(
                """
                INSERT INTO resources
                    (title, description, type, course_level, branch, semester, difficulty,
                     tags, source_platform, author_or_faculty, url, stock_count, views, likes, full_content, uploaded_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item["title"],
                    item["description"],
                    item["type"],
                    item["course_level"],
                    item["branch"],
                    item["semester"],
                    item["difficulty"],
                    item["tags"],
                    item["source_platform"],
                    item["author_or_faculty"],
                    item["url"],
                    item["stock_count"],
                    item["views"],
                    item["likes"],
                    rich_notes,
                    admin_id,
                ),
            )
        elif not (existing_rec.get("full_content") or "").strip():
            exec_fn(
                "UPDATE resources SET full_content = ?, author_or_faculty = ? WHERE id = ?",
                (rich_notes, item["author_or_faculty"], existing_rec["id"]),
            )

    # Ensure any custom/admin-added resources also have clean non-empty syllabus notes fallback
    for r in fetch_all_fn("SELECT id, title, description, branch, semester, course_level, author_or_faculty, source_platform, tags FROM resources WHERE full_content = '' OR full_content IS NULL"):
        exec_fn(
            "UPDATE resources SET full_content = ? WHERE id = ?",
            (seed_data.build_detailed_full_content(r), r["id"]),
        )

    # Also keep legacy study_materials populated for backward compatibility
    if fetch_one_fn("SELECT COUNT(*) AS cnt FROM study_materials")["cnt"] == 0:
        subject_map = {r["branch_id"]: r["subject_id"] for r in fetch_all_fn("SELECT subject_id, branch_id FROM subjects")}
        type_map = {
            "Book": "PDF_Book",
            "E-Book": "PDF_Book",
            "Video": "Lecture_Video",
            "Notes": "Handwritten_Notes",
            "PYQ": "GATE_PYQ",
            "Practical Manual": "Handwritten_Notes",
        }
        for item in seed_data.CODEX_RESOURCES[:20]:
            b_id = branch_map.get(item["branch"], branch_map["GEN"])
            s_id = subject_map.get(b_id, next(iter(subject_map.values())))
            exec_fn(
                """
                INSERT INTO study_materials
                    (branch_id, subject_id, title, material_type, level, semester, source_platform,
                     author_or_faculty, resource_url, summary_notes, uploaded_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    b_id,
                    s_id,
                    item["title"],
                    type_map.get(item["type"], "PDF_Book"),
                    item["course_level"],
                    str(item["semester"]) if item["semester"] else "All",
                    item["source_platform"],
                    item["author_or_faculty"],
                    item["url"],
                    item["description"],
                    admin_id,
                ),
            )

    if fetch_one_fn("SELECT COUNT(*) AS cnt FROM chat_history")["cnt"] == 0:
        now_str = config.now_ist_display()
        for msg in DEFAULT_CHAT_MESSAGES:
            exec_fn(
                "INSERT INTO chat_history (user_id, masked_alias, branch_code, message, created_at) VALUES (?, ?, ?, ?, ?)",
                (None, msg["masked_alias"], msg["branch_code"], msg["message"], now_str),
            )

    if admin_id and fetch_one_fn("SELECT COUNT(*) AS cnt FROM branch_messages")["cnt"] == 0:
        now_str = config.now_ist_display()
        initial_notices = [
            (
                admin_id,
                "Library Admin",
                "admin",
                "ADMIN-01",
                "ALL",
                0,
                "Welcome to CodexLibra Branch Chat! All official semester syllabus PDFs, GATE PYQs, and department notices will be pinned here.",
                "",
                "",
                1,
                now_str,
            ),
            (
                admin_id,
                "Library Admin",
                "admin",
                "ADMIN-01",
                "CSE",
                3,
                "CSE Sem 3 DSA & Algorithms Formula Sheets (Cormen & Narasimha Karumanchi) are live in Study Hub with Print/Save as PDF.",
                "/learning?branch=CSE",
                "Open CSE Study Hub Notes",
                1,
                now_str,
            ),
        ]
        for row in initial_notices:
            exec_fn(
                """
                INSERT INTO branch_messages
                    (sender_id, sender_name, sender_role, sender_reg_no, target_branch, target_semester,
                     message_text, attachment_url, attachment_title, is_pinned, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                row,
            )


def _seed_defaults(exec_fn, fetch_one_fn, fetch_all_fn):
    """Seed initial demo users, physical books, and CodexLibra catalog."""
    if fetch_one_fn("SELECT COUNT(*) AS cnt FROM users")["cnt"] == 0:
        demo_users = [
            ("admin", "admin@codexlibra.local", "9999999999", "Library Admin", generate_password_hash("admin123"), "admin", "GATE", "CSE", "8", "GATE CS"),
            ("student", "student@codexlibra.local", "8888888888", "Prince Kumar", generate_password_hash("student123"), "student", "BTech", "CSE", "4", "Software Developer (SDE)"),
        ]
        for username, email, mobile, full_name, pw_hash, role, c_level, branch, sem, target_job in demo_users:
            exec_fn(
                "INSERT INTO users (username, email, mobile, full_name, password_hash, role, course_level, branch, semester, target_job, is_verified, interest_profile) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (username, email, mobile, full_name, pw_hash, role, c_level, branch, sem, target_job, "{}"),
            )

    if fetch_one_fn("SELECT COUNT(*) AS cnt FROM books")["cnt"] == 0:
        for book in DEFAULT_BOOKS:
            exec_fn(
                "INSERT INTO books (title, author, subject, available_copies, preview_text) VALUES (?, ?, ?, ?, ?)",
                (book["title"], book["author"], book["subject"], book["available_copies"], book["preview_text"]),
            )

    _seed_codex_catalog(exec_fn, fetch_one_fn, fetch_all_fn)


def init_db():
    """Initialize all tables, migrate existing columns safely, and seed content."""
    try:
        conn = get_mysql_connection()
        try:
            with conn.cursor() as cursor:
                for ddl in MYSQL_DDL:
                    cursor.execute(ddl)
                _migrate_mysql_tables(cursor)

                def _exec(sql, params=()):
                    cursor.execute(sql.replace("?", "%s"), params)

                def _one(sql, params=()):
                    cursor.execute(sql.replace("?", "%s"), params)
                    return cursor.fetchone()

                def _all(sql, params=()):
                    cursor.execute(sql.replace("?", "%s"), params)
                    return cursor.fetchall()

                _seed_defaults(_exec, _one, _all)
            conn.commit()
            return "mysql"
        finally:
            conn.close()
    except pymysql.MySQLError:
        conn = get_sqlite_connection()
        try:
            for ddl in SQLITE_DDL:
                conn.execute(ddl)
            _migrate_sqlite_tables(conn)

            def _exec(sql, params=()):
                conn.execute(sql, params)

            def _one(sql, params=()):
                return dict(conn.execute(sql, params).fetchone())

            def _all(sql, params=()):
                return [dict(r) for r in conn.execute(sql, params).fetchall()]

            _seed_defaults(_exec, _one, _all)
            conn.commit()
            return "sqlite"
        finally:
            conn.close()


def query_all(sql, params=()):
    """Run a SELECT query and return a list of dicts from MySQL or SQLite."""
    try:
        conn = get_mysql_connection()
        try:
            with conn.cursor() as cursor:
                cursor.execute(sql.replace("?", "%s"), params)
                return cursor.fetchall()
        finally:
            conn.close()
    except pymysql.MySQLError:
        conn = get_sqlite_connection()
        try:
            rows = conn.execute(sql, params).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()


def query_one(sql, params=()):
    """Run a SELECT query and return a single dict or None from MySQL or SQLite."""
    rows = query_all(sql, params)
    return rows[0] if rows else None


def execute_db(sql, params=()):
    """Run an INSERT/UPDATE/DELETE statement and return lastrowid."""
    try:
        conn = get_mysql_connection()
        try:
            with conn.cursor() as cursor:
                cursor.execute(sql.replace("?", "%s"), params)
                last_id = cursor.lastrowid
            conn.commit()
            return last_id
        finally:
            conn.close()
    except pymysql.MySQLError:
        conn = get_sqlite_connection()
        try:
            cursor = conn.execute(sql, params)
            conn.commit()
            return cursor.lastrowid
        finally:
            conn.close()


def get_active_backend():
    """Return 'mysql' if MySQL server is reachable, else 'sqlite'."""
    try:
        conn = get_mysql_connection()
        conn.close()
        return "mysql"
    except pymysql.MySQLError:
        return "sqlite"
