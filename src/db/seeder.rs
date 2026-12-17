//! Idempotent database seeder bootstrapping initial accounts (`owner` in
//! production; `admin` + `contestant` + starter fixtures in development/test),
//! compilers/languages, and navigation items.

use crate::auth::hash_password;
use sqlx::{PgPool, Row};
use tracing::info;

/// Validates `INITIAL_OWNER_*` credentials required on initial production bootstrap.
///
/// Enforces non-empty username/email, password length >= 12, and rejection of
/// placeholder substrings (`CHANGE_ME`, `REPLACE_WITH`) or the weak literal `"admin"`.
pub fn validate_initial_owner_creds(
    username: &str,
    email: &str,
    password: &str,
) -> Result<(), String> {
    let clean_user = username.trim();
    let clean_email = email.trim();

    if clean_user.is_empty() {
        return Err("INITIAL_OWNER_USERNAME must be non-empty in production".to_string());
    }
    if clean_email.is_empty() {
        return Err("INITIAL_OWNER_EMAIL must be non-empty in production".to_string());
    }
    if clean_user.contains("CHANGE_ME") || clean_user.contains("REPLACE_WITH") {
        return Err("INITIAL_OWNER_USERNAME must not contain placeholder text".to_string());
    }
    if clean_email.contains("CHANGE_ME") || clean_email.contains("REPLACE_WITH") {
        return Err("INITIAL_OWNER_EMAIL must not contain placeholder text".to_string());
    }
    if password.len() < 12 {
        return Err("INITIAL_OWNER_PASSWORD must be at least 12 characters long".to_string());
    }
    if password.contains("CHANGE_ME") || password.contains("REPLACE_WITH") {
        return Err("INITIAL_OWNER_PASSWORD must not contain placeholder text".to_string());
    }
    if password.eq_ignore_ascii_case("admin") {
        return Err("INITIAL_OWNER_PASSWORD must not be 'admin'".to_string());
    }

    Ok(())
}

/// Inserts supported compiler/language definitions idempotently (`ON CONFLICT (key) DO NOTHING`).
async fn seed_languages(pool: &PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let languages = [
        ("CPP14", "C++14 (GCC 14)", "cpp14", "C++14", "c_cpp"),
        (
            "cpp_themis",
            "C++ Themis (C++14)",
            "cpp_themis",
            "C++14",
            "c_cpp",
        ),
        ("C11", "C11 (GCC 14)", "c11", "C11", "c_cpp"),
        ("PAS", "Free Pascal 3.2 (.pas)", "pas", "Pascal", "pascal"),
        ("PP", "Free Pascal 3.2 (.pp)", "pp", "Pascal", "pascal"),
        ("PY3", "Python 3.13", "py3", "Python", "python"),
        ("JAVA", "Java 21 (OpenJDK)", "java", "Java", "java"),
        ("C", "C (GCC 14)", "c", "C", "c_cpp"),
        ("CPP20", "C++20 (GCC 14)", "cpp", "C++", "c_cpp"),
        ("CPP23", "C++23 (GCC 14)", "cpp", "C++", "c_cpp"),
        ("PYPY3", "PyPy 3.10", "pypy3", "Python", "python"),
        ("RUST", "Rust 1.100.0", "rs", "Rust", "rust"),
        ("GO", "Go 1.23", "go", "Go", "golang"),
        (
            "JS",
            "JavaScript (Node 26)",
            "js",
            "JavaScript",
            "javascript",
        ),
        ("TS", "TypeScript 5.7", "ts", "TypeScript", "typescript"),
    ];

    for (key, name, s_name, c_name, mode) in languages {
        sqlx::query(
            r#"
            INSERT INTO languages (key, name, short_name, common_name, ace_mode)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (key) DO NOTHING
            "#,
        )
        .bind(key)
        .bind(name)
        .bind(s_name)
        .bind(c_name)
        .bind(mode)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Inserts baseline navigation items idempotently without duplicating keys across restarts.
async fn seed_navbar(pool: &PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let nav_items = [
        ("problems", "Problems", "/problems", 1),
        ("submissions", "Status", "/submissions", 2),
        ("contests", "Contests", "/contests", 3),
        ("users", "Users", "/users", 4),
        ("about", "About", "/about", 5),
    ];

    for (key, label, path, order) in nav_items {
        sqlx::query(
            r#"
            INSERT INTO navbar (key, label, path, order_num)
            SELECT $1, $2, $3, $4
            WHERE NOT EXISTS (SELECT 1 FROM navbar WHERE key = $1)
            "#,
        )
        .bind(key)
        .bind(label)
        .bind(path)
        .bind(order)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Resolves initial owner credentials strictly once from `INITIAL_OWNER_*` (or legacy `ADMIN_*` fallback).
fn resolve_initial_owner_env() -> (String, String, String, bool) {
    let u = std::env::var("INITIAL_OWNER_USERNAME")
        .or_else(|_| std::env::var("TYYOJ_OWNER_USERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let e = std::env::var("INITIAL_OWNER_EMAIL")
        .or_else(|_| std::env::var("TYYOJ_OWNER_EMAIL"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let p = std::env::var("INITIAL_OWNER_PASSWORD")
        .or_else(|_| std::env::var("TYYOJ_OWNER_PASSWORD"))
        .ok()
        .filter(|s| !s.is_empty());

    if u.is_some() || e.is_some() || p.is_some() {
        return (
            u.unwrap_or_default(),
            e.unwrap_or_default(),
            p.unwrap_or_default(),
            true,
        );
    }

    let legacy_u = std::env::var("ADMIN_USERNAME")
        .or_else(|_| std::env::var("ADMIN_USER"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let legacy_e = std::env::var("ADMIN_EMAIL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let legacy_p = std::env::var("ADMIN_PASSWORD")
        .or_else(|_| std::env::var("ADMIN_PASS"))
        .ok()
        .filter(|s| !s.is_empty());

    let any_legacy = legacy_u.is_some() || legacy_e.is_some() || legacy_p.is_some();
    (
        legacy_u.unwrap_or_default(),
        legacy_e.unwrap_or_default(),
        legacy_p.unwrap_or_default(),
        any_legacy,
    )
}

/// Ensures initial `owner` bootstrap runs strictly ONCE in a transaction, locked via
/// `misc_config('initial_owner_bootstrapped') = 'true'` or an existing `'owner'` row.
async fn bootstrap_initial_owner(
    pool: &PgPool,
    is_prod: bool,
) -> Result<(bool, Option<i32>), Box<dyn std::error::Error>> {
    let mut tx = pool.begin().await?;

    let lock_flag: Option<String> = sqlx::query_scalar(
        "SELECT value FROM misc_config WHERE key = 'initial_owner_bootstrapped'",
    )
    .fetch_optional(&mut *tx)
    .await?;

    let owner_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE admin_tier = 'owner')")
            .fetch_one(&mut *tx)
            .await?;

    if lock_flag.as_deref() == Some("true") || owner_exists {
        info!("Initial owner bootstrap already completed; skipping .env credential initialization");
        let existing_id: Option<i32> = sqlx::query_scalar(
            "SELECT id FROM users WHERE admin_tier = 'owner' ORDER BY id ASC LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let fallback_id = match existing_id {
            Some(id) => Some(id),
            None => {
                sqlx::query_scalar("SELECT id FROM users ORDER BY id ASC LIMIT 1")
                    .fetch_optional(&mut *tx)
                    .await?
            }
        };
        tx.commit().await?;
        return Ok((true, fallback_id));
    }

    let (env_u, env_e, env_p, has_env_creds) = resolve_initial_owner_env();
    let (clean_username, clean_email, raw_password) = if is_prod || has_env_creds {
        let email = if !is_prod && env_e.is_empty() && !env_u.is_empty() {
            format!("{}@tyyoj.local", env_u)
        } else {
            env_e
        };
        validate_initial_owner_creds(&env_u, &email, &env_p)?;
        (env_u, email, env_p)
    } else {
        (
            "admin".to_string(),
            "admin@tyyoj.local".to_string(),
            "admin".to_string(),
        )
    };

    let owner_hash = hash_password(&raw_password)?;
    let row = sqlx::query(
        r#"
        INSERT INTO users (username, email, password_hash, is_active, is_staff, is_superuser, admin_tier, media_quota_bytes)
        VALUES ($1, $2, $3, TRUE, TRUE, TRUE, 'owner', NULL)
        RETURNING id
        "#,
    )
    .bind(&clean_username)
    .bind(&clean_email)
    .bind(owner_hash)
    .fetch_one(&mut *tx)
    .await?;

    let owner_id: i32 = row.get("id");
    let (pts, rating, about) = if is_prod {
        (0.0_f64, 0_i32, "")
    } else {
        (500.0_f64, 0_i32, "TYYOJ Administrator & System Operator")
    };

    sqlx::query(
        r#"
        INSERT INTO profiles (user_id, display_rank, points, rating, about)
        VALUES ($1, 'admin', $2, $3, $4)
        ON CONFLICT (user_id) DO NOTHING
        "#,
    )
    .bind(owner_id)
    .bind(pts)
    .bind(rating)
    .bind(about)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO misc_config (key, value, updated_at)
        VALUES ('initial_owner_bootstrapped', 'true', NOW())
        ON CONFLICT (key) DO UPDATE SET value = 'true', updated_at = NOW()
        "#,
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    info!(owner_id, username = %clean_username, "Bootstrapped initial owner account and locked one-time .env initialization.");
    Ok((false, Some(owner_id)))
}

/// Seeds baseline development/test fixtures or minimal production owner/languages/navbar rows.
pub async fn seed_database(pool: &PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let is_prod = crate::api::v2_routes::current_tyyoj_env() == "production";

    if is_prod {
        info!("Seeding TYYOJ database in production mode (owner, languages, navbar only)...");
        bootstrap_initial_owner(pool, true).await?;
        seed_languages(pool).await?;
        seed_navbar(pool).await?;
        info!("Production database seeding completed successfully.");
        return Ok(());
    }

    info!("Seeding TYYOJ database (demo.json, languages, navbar)...");

    // 1. One-time initial owner bootstrap (never creates or overwrites after initial bootstrap)
    let (already_bootstrapped, maybe_owner_id) = bootstrap_initial_owner(pool, false).await?;
    seed_languages(pool).await?;
    seed_navbar(pool).await?;

    if already_bootstrapped {
        return Ok(());
    }

    let user_id = match maybe_owner_id {
        Some(id) => id,
        None => return Ok(()),
    };

    // 2. Demo User: 'contestant' with password 'contestant'
    let contestant_hash = hash_password("contestant")?;
    let c_row = sqlx::query(
        r#"
        INSERT INTO users (username, email, password_hash, is_active, is_staff, is_superuser)
        VALUES ('contestant', 'contestant@tyyoj.local', $1, TRUE, FALSE, FALSE)
        ON CONFLICT (username) DO NOTHING
        RETURNING id
        "#,
    )
    .bind(contestant_hash)
    .fetch_optional(pool)
    .await?;

    if let Some(r) = c_row {
        let cid: i32 = r.get("id");
        let _ = sqlx::query(
            r#"
            INSERT INTO profiles (user_id, display_rank, points, rating, about)
            VALUES ($1, 'user', 250.0, 0, 'Competitive Programmer')
            ON CONFLICT (user_id) DO NOTHING
            "#,
        )
        .bind(cid)
        .execute(pool)
        .await;
    }

    // 3. Languages and 4. Navbar
    seed_languages(pool).await?;
    seed_navbar(pool).await?;

    // 5. Canonical Demo Problems: aplusb, fibonacci
    let problems = [
        (
            "aplusb",
            "A Plus B",
            "Given two integers $A$ and $B$, output their sum $A + B$.\n\n### Input\nTwo space-separated integers $A, B$ ($0 \\le A, B \\le 10^9$).\n\n### Output\nA single integer representing $A + B$.",
            100,
            1.0,
            65536,
            800_i32,
        ),
        (
            "fibonacci",
            "Fibonacci Numbers",
            "Compute the $N$-th Fibonacci number modulo $10^9 + 7$.\n\n### Input\nA single integer $N$ ($1 \\le N \\le 10^6$).\n\n### Output\n$F_N \\pmod{10^9+7}$.",
            100,
            1.0,
            65536,
            1000_i32,
        ),
    ];

    for (code, name, desc, points, tl, ml, difficulty_rating) in problems {
        let p_row = sqlx::query(
            r#"
            INSERT INTO problems (code, name, description, points, time_limit, memory_limit, difficulty_rating, is_public, author_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE, $8)
            ON CONFLICT (code) DO UPDATE
            SET name = EXCLUDED.name,
                description = EXCLUDED.description,
                difficulty_rating = EXCLUDED.difficulty_rating
            RETURNING id
            "#,
        )
        .bind(code)
        .bind(name)
        .bind(desc)
        .bind(points)
        .bind(tl)
        .bind(ml)
        .bind(difficulty_rating)
        .bind(user_id)
        .fetch_one(pool)
        .await?;

        let prob_id: i32 = p_row.get("id");

        if code == "aplusb" {
            let _ = sqlx::query(
                r#"
                INSERT INTO testcases (problem_id, order_num, input_data, output_data, points, is_pretest)
                SELECT $1, v.order_num, v.input_data, v.output_data, v.points, v.is_pretest
                FROM (VALUES
                    (1, '2 3', '5', 50, TRUE),
                    (2, '100 200', '300', 50, FALSE)
                ) AS v(order_num, input_data, output_data, points, is_pretest)
                WHERE NOT EXISTS (SELECT 1 FROM testcases WHERE problem_id = $1)
                "#,
            )
            .bind(prob_id)
            .execute(pool)
            .await;

            // Seed Problem Translations for aplusb
            let _ = sqlx::query(
                r#"
                INSERT INTO judge_problemtranslation (problem_id, lang, name, description, input_format, output_format, constraints, notes, editorial)
                VALUES
                ($1, 'vi', 'Cộng Hai Số', 'Cho hai số nguyên $A$ và $B$. Hãy tính tổng $A + B$ của chúng.', 'Hai số nguyên cách nhau bởi dấu cách $A, B$ ($0 \le A, B \le 10^9$).', 'Một số nguyên duy nhất là kết quả của $A + B$.', '$0 \le A, B \le 10^9$', 'Ví dụ: $2 + 3 = 5$.', 'Sử dụng phép cộng cơ bản trong $O(1)$.'),
                ($1, 'en', 'A Plus B', 'Given two integers $A$ and $B$, compute and output their sum $A + B$.', 'Two space-separated integers $A, B$ ($0 \le A, B \le 10^9$).', 'A single integer representing $A + B$.', '$0 \le A, B \le 10^9$', 'Example: $2 + 3 = 5$.', 'Elementary addition in $O(1)$ time complexity.')
                ON CONFLICT (problem_id, lang) DO UPDATE SET
                    name = EXCLUDED.name,
                    description = EXCLUDED.description,
                    input_format = EXCLUDED.input_format,
                    output_format = EXCLUDED.output_format,
                    constraints = EXCLUDED.constraints,
                    notes = EXCLUDED.notes,
                    editorial = EXCLUDED.editorial,
                    updated_at = NOW()
                "#,
            )
            .bind(prob_id)
            .execute(pool)
            .await;
        } else if code == "fibonacci" {
            let _ = sqlx::query(
                r#"
                INSERT INTO testcases (problem_id, order_num, input_data, output_data, points, is_pretest)
                SELECT $1, v.order_num, v.input_data, v.output_data, v.points, v.is_pretest
                FROM (VALUES
                    (1, '5', '5', 25, TRUE),
                    (2, '10', '55', 75, FALSE)
                ) AS v(order_num, input_data, output_data, points, is_pretest)
                WHERE NOT EXISTS (SELECT 1 FROM testcases WHERE problem_id = $1)
                "#,
            )
            .bind(prob_id)
            .execute(pool)
            .await;

            // Seed Problem Translations for fibonacci
            let _ = sqlx::query(
                r#"
                INSERT INTO judge_problemtranslation (problem_id, lang, name, description, input_format, output_format, constraints, notes, editorial)
                VALUES
                ($1, 'vi', 'Số Fibonacci', 'Tìm số Fibonacci thứ $N$ modulo $10^9 + 7$, với $F_1 = 1, F_2 = 1$.', 'Một số nguyên duy nhất $N$ ($1 \le N \le 10^6$).', 'Một số nguyên duy nhất là $F_N \pmod{10^9+7}$.', '$1 \le N \le 10^6$', 'Dùng quy hoạch động hoặc nhân ma trận.', 'Quy hoạch động trong $O(N)$ hoặc ma trận trong $O(\log N)$.'),
                ($1, 'en', 'Fibonacci Numbers', 'Compute the $N$-th Fibonacci number modulo $10^9 + 7$, with $F_1 = 1, F_2 = 1$.', 'A single integer $N$ ($1 \le N \le 10^6$).', 'A single integer representing $F_N \pmod{10^9+7}$.', '$1 \le N \le 10^6$', 'Use dynamic programming or matrix exponentiation.', 'Dynamic programming in $O(N)$ or matrix exponentiation in $O(\log N)$.')
                ON CONFLICT (problem_id, lang) DO UPDATE SET
                    name = EXCLUDED.name,
                    description = EXCLUDED.description,
                    input_format = EXCLUDED.input_format,
                    output_format = EXCLUDED.output_format,
                    constraints = EXCLUDED.constraints,
                    notes = EXCLUDED.notes,
                    editorial = EXCLUDED.editorial,
                    updated_at = NOW()
                "#,
            )
            .bind(prob_id)
            .execute(pool)
            .await;
        }
    }

    // 6. Demo Contest: TYYOJ Welcome Contest
    let contest_row = sqlx::query(
        r#"
        INSERT INTO contests (key, name, description, start_time, end_time, format, format_name, is_frozen, is_rated, is_public, is_private)
        VALUES (
            'tyyoj-round-1',
            'TYYOJ Opening Contest 2026',
            'Welcome to the inaugural Toi Yêu Yuri Online Judge round!',
            NOW() - INTERVAL '1 hour',
            NOW() + INTERVAL '23 hours',
            'tyyoj',
            'tyyoj',
            FALSE,
            TRUE,
            TRUE,
            FALSE
        )
        ON CONFLICT (key) WHERE deleted_at IS NULL DO UPDATE SET
            name = EXCLUDED.name,
            description = EXCLUDED.description,
            is_public = TRUE
        RETURNING id
        "#,
    )
    .fetch_one(pool)
    .await?;

    let contest_id: i32 = contest_row.get("id");

    // Ensure seeded contest always has at least one problem attached ('aplusb')
    let _ = sqlx::query(
        r#"
        INSERT INTO contest_problems (contest_id, problem_id, letter, label, order_index, points, partial)
        SELECT $1, p.id, 'A', 'A', 1, 100.0, TRUE
        FROM problems p
        WHERE p.code = 'aplusb'
        ON CONFLICT (contest_id, problem_id) DO NOTHING
        "#,
    )
    .bind(contest_id)
    .execute(pool)
    .await;

    let _ = sqlx::query(
        r#"
        INSERT INTO judge_contesttranslation (contest_id, lang, name, description, rules)
        VALUES
        ($1, 'vi', 'Kỳ Thi Khai Mạc TYYOJ 2026', 'Chào mừng các thí sinh đến với kỳ thi lập trình thi đấu khai mạc nền tảng TYYOJ!', 'Thể thức thi ACM/ICPC hoặc TYYOJ chuẩn. Nghiêm cấm mọi hành vi gian lận sao chép mã nguồn.'),
        ($1, 'en', 'TYYOJ Opening Contest 2026', 'Welcome to the inaugural official contest of Toi Yêu Yuri Online Judge!', 'Standard ICPC/TYYOJ contest format. Zero tolerance for plagiarism and unauthorized collaboration.')
        ON CONFLICT (contest_id, lang) DO UPDATE SET
            name = EXCLUDED.name,
            description = EXCLUDED.description,
            rules = EXCLUDED.rules,
            updated_at = NOW()
        "#,
    )
    .bind(contest_id)
    .execute(pool)
    .await;

    // 7. Demo Organization: TYYOJ Club
    let org_row = sqlx::query(
        r#"
        INSERT INTO organizations (slug, name, about, max_members, max_problems)
        VALUES ('vnoi', 'TYYOJ Competitive Programming Club', 'Community dedicated to algorithmic problem solving and informatics olympiad training.', 200, 100)
        ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name
        RETURNING id
        "#,
    )
    .fetch_one(pool)
    .await?;

    let org_id: i32 = org_row.get("id");

    let _ = sqlx::query(
        r#"
        INSERT INTO judge_organizationtranslation (organization_id, lang, name, about, notice)
        VALUES
        ($1, 'vi', 'Câu Lạc Bộ Lập Trình Thi Đấu TYYOJ', 'Cộng đồng học thuật và luyện tập thuật toán dành cho học sinh, sinh viên yêu thích giải thuật.', 'Các buổi luyện tập thuật toán chuyên sâu được tổ chức vào tối Thứ Bảy hàng tuần.'),
        ($1, 'en', 'TYYOJ Competitive Programming Club', 'Community dedicated to algorithmic problem solving and informatics olympiad training.', 'Weekly algorithmic training rounds and discussions held every Saturday evening.')
        ON CONFLICT (organization_id, lang) DO UPDATE SET
            name = EXCLUDED.name,
            about = EXCLUDED.about,
            notice = EXCLUDED.notice,
            updated_at = NOW()
        "#,
    )
    .bind(org_id)
    .execute(pool)
    .await;

    // 8. Demo Blog Post: Welcome Blog
    let blog_row = sqlx::query(
        r#"
        INSERT INTO blogs (user_id, slug, title, summary, content, is_pinned, is_sticky, is_global, is_public, publish_after)
        VALUES ($1, 'welcome-to-tyyoj', 'Welcome to Toi Yêu Yuri Online Judge', 'Introduction to the TYYOJ algorithmic competitive programming platform.', 'Toi Yêu Yuri Online Judge (TYYOJ) is a modern, libre competitive programming and automated grading platform built for fast problem solving, fair contests, and algorithmic learning.', TRUE, TRUE, TRUE, TRUE, NOW())
        ON CONFLICT (slug) DO UPDATE SET
            title = EXCLUDED.title,
            summary = CASE WHEN blogs.summary = '' THEN EXCLUDED.summary ELSE blogs.summary END,
            content = EXCLUDED.content,
            is_sticky = TRUE,
            is_global = TRUE,
            is_pinned = TRUE,
            deleted_at = NULL
        RETURNING id
        "#,
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;

    let blog_id: i32 = blog_row.get("id");

    let _ = sqlx::query(
        "INSERT INTO blog_post_authors (blog_id, user_id, author_order) VALUES ($1, $2, 0) ON CONFLICT (blog_id, user_id) DO NOTHING",
    )
    .bind(blog_id)
    .bind(user_id)
    .execute(pool)
    .await;

    let _ = sqlx::query(
        r#"
        INSERT INTO blog_post_tags (blog_id, tag_id)
        SELECT $1, id FROM blog_tags WHERE slug = 'olympiad-announcements'
        ON CONFLICT (blog_id, tag_id) DO NOTHING
        "#,
    )
    .bind(blog_id)
    .execute(pool)
    .await;

    let _ = sqlx::query(
        r#"
        INSERT INTO judge_blogposttranslation (blogpost_id, lang, title, content, summary)
        VALUES
        ($1, 'vi', 'Chào Mừng Đến Với Toi Yêu Yuri Online Judge', 'Toi Yêu Yuri Online Judge (TYYOJ) là nền tảng luyện tập và chấm thi lập trình thi đấu chuẩn mực quốc tế, phục vụ giải bài tập, tổ chức kỳ thi công bằng và rèn luyện tư duy thuật toán.', 'Giới thiệu về nền tảng luyện tập thuật toán trực tuyến TYYOJ.'),
        ($1, 'en', 'Welcome to Toi Yêu Yuri Online Judge', 'Toi Yêu Yuri Online Judge (TYYOJ) is a modern, libre competitive programming and automated grading platform built for fast problem solving, fair contests, and algorithmic learning.', 'Introduction to the TYYOJ algorithmic competitive programming platform.')
        ON CONFLICT (blogpost_id, lang) DO UPDATE SET
            title = EXCLUDED.title,
            content = EXCLUDED.content,
            summary = EXCLUDED.summary,
            updated_at = NOW()
        "#,
    )
    .bind(blog_id)
    .execute(pool)
    .await;

    info!("Database seeding completed successfully.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_owner_creds_validation() {
        assert!(
            validate_initial_owner_creds(
                "site_owner",
                "owner@tyyoj.example",
                "StrongOwnerPass!2026"
            )
            .is_ok()
        );

        assert!(
            validate_initial_owner_creds("", "owner@tyyoj.example", "StrongOwnerPass!2026")
                .is_err()
        );
        assert!(
            validate_initial_owner_creds("   ", "owner@tyyoj.example", "StrongOwnerPass!2026")
                .is_err()
        );
        assert!(validate_initial_owner_creds("owner", "", "StrongOwnerPass!2026").is_err());
        assert!(
            validate_initial_owner_creds("owner", "owner@tyyoj.example", "short12345").is_err()
        );
        assert!(validate_initial_owner_creds("owner", "owner@tyyoj.example", "admin").is_err());
        assert!(
            validate_initial_owner_creds("owner", "owner@tyyoj.example", "CHANGE_ME_123456")
                .is_err()
        );
        assert!(
            validate_initial_owner_creds("owner", "owner@tyyoj.example", "REPLACE_WITH_SECRET")
                .is_err()
        );
        assert!(
            validate_initial_owner_creds(
                "CHANGE_ME_user",
                "owner@tyyoj.example",
                "StrongOwnerPass!2026"
            )
            .is_err()
        );
        assert!(
            validate_initial_owner_creds("owner", "REPLACE_WITH_email@x.y", "StrongOwnerPass!2026")
                .is_err()
        );
    }
}
