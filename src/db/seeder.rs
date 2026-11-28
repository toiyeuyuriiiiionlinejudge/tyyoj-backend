//! Idempotent database seeder bootstrapping initial accounts (`admin`,
//! `contestant`), compilers/languages, navigation items, blog posts, and starter problems.

use crate::auth::hash_password;
use sqlx::{PgPool, Row};
use tracing::info;

/// Seeds baseline development/production rows if not already present.
pub async fn seed_database(pool: &PgPool) -> Result<(), Box<dyn std::error::Error>> {
    info!("Seeding TYYOJ database (demo.json, languages, navbar)...");

    // 1. Admin user with known password 'admin' (Argon2 hashed, bootstrap owner)
    let admin_hash = hash_password("admin").unwrap();
    let row = sqlx::query(
        r#"
        INSERT INTO users (username, email, password_hash, is_active, is_staff, is_superuser, admin_tier, media_quota_bytes)
        VALUES ('admin', 'admin@tyyoj.local', $1, TRUE, TRUE, TRUE, 'owner', NULL)
        ON CONFLICT (username) DO UPDATE
        SET is_staff = TRUE, is_superuser = TRUE, admin_tier = 'owner', media_quota_bytes = NULL
        RETURNING id
        "#,
    )
    .bind(admin_hash)
    .fetch_one(pool)
    .await?;

    let user_id: i32 = row.get("id");

    let _ = sqlx::query(
        r#"
        INSERT INTO profiles (user_id, display_rank, points, rating, about)
        VALUES ($1, 'admin', 500.0, 2400, 'TYYOJ Administrator & System Operator')
        ON CONFLICT (user_id) DO UPDATE
        SET display_rank = 'admin', rating = 2400
        "#,
    )
    .bind(user_id)
    .execute(pool)
    .await?;

    // 2. Demo User: 'contestant' with password 'contestant'
    let contestant_hash = hash_password("contestant").unwrap();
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
            VALUES ($1, 'candidate_master', 250.0, 1920, 'Competitive Programmer')
            ON CONFLICT (user_id) DO NOTHING
            "#,
        )
        .bind(cid)
        .execute(pool)
        .await;
    }

    // 3. Languages from language_all.json (including the 6 default supported languages)
    let languages = [
        ("CPP14", "C++14 (GCC 14)", "cpp14", "C++14", "c_cpp"),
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
        ("JS", "JavaScript (Node 26)", "js", "JavaScript", "javascript"),
        ("TS", "TypeScript 5.7", "ts", "TypeScript", "typescript"),
    ];

    for (key, name, s_name, c_name, mode) in languages {
        let _ = sqlx::query(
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

    // 4. Navbar items from navbar.json
    let nav_items = [
        ("problems", "Problems", "/problems", 1),
        ("submissions", "Status", "/submissions", 2),
        ("contests", "Contests", "/contests", 3),
        ("users", "Users", "/users", 4),
        ("about", "About", "/about", 5),
    ];

    for (key, label, path, order) in nav_items {
        let _ = sqlx::query(
            r#"
            INSERT INTO navbar (key, label, path, order_num)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (id) DO NOTHING
            "#,
        )
        .bind(key)
        .bind(label)
        .bind(path)
        .bind(order)
        .execute(pool)
        .await?;
    }

    // 5. Canonical Demo Problems: aplusb, fibonacci
    let problems = [
        (
            "aplusb",
            "A Plus B",
            "Given two integers $A$ and $B$, output their sum $A + B$.\n\n### Input\nTwo space-separated integers $A, B$ ($0 \\le A, B \\le 10^9$).\n\n### Output\nA single integer representing $A + B$.",
            100,
            1.0,
            65536,
        ),
        (
            "fibonacci",
            "Fibonacci Numbers",
            "Compute the $N$-th Fibonacci number modulo $10^9 + 7$.\n\n### Input\nA single integer $N$ ($1 \\le N \\le 10^6$).\n\n### Output\n$F_N \\pmod{10^9+7}$.",
            100,
            1.0,
            65536,
        ),
    ];

    for (code, name, desc, points, tl, ml) in problems {
        let p_row = sqlx::query(
            r#"
            INSERT INTO problems (code, name, description, points, time_limit, memory_limit, is_public, author_id)
            VALUES ($1, $2, $3, $4, $5, $6, TRUE, $7)
            ON CONFLICT (code) DO UPDATE
            SET name = EXCLUDED.name, description = EXCLUDED.description
            RETURNING id
            "#,
        )
        .bind(code)
        .bind(name)
        .bind(desc)
        .bind(points)
        .bind(tl)
        .bind(ml)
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
        INSERT INTO blogs (user_id, slug, title, content, is_pinned)
        VALUES ($1, 'welcome-to-tyyoj', 'Welcome to Toi Yêu Yuri Online Judge', 'Toi Yêu Yuri Online Judge (TYYOJ) is a modern, libre competitive programming and automated grading platform featuring offline KaTeX and multi-tiered sandbox isolation.', TRUE)
        ON CONFLICT (slug) DO UPDATE SET title = EXCLUDED.title, content = EXCLUDED.content
        RETURNING id
        "#,
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;

    let blog_id: i32 = blog_row.get("id");

    let _ = sqlx::query(
        r#"
        INSERT INTO judge_blogposttranslation (blogpost_id, lang, title, content, summary)
        VALUES
        ($1, 'vi', 'Chào Mừng Đến Với Toi Yêu Yuri Online Judge', 'Toi Yêu Yuri Online Judge (TYYOJ) là nền tảng luyện tập và chấm thi lập trình thi đấu chuẩn mực quốc tế, hỗ trợ KaTeX offline và máy chấm cách ly an toàn.', 'Giới thiệu về nền tảng luyện tập thuật toán trực tuyến TYYOJ.'),
        ($1, 'en', 'Welcome to Toi Yêu Yuri Online Judge', 'Toi Yêu Yuri Online Judge (TYYOJ) is a modern, libre competitive programming and automated grading platform featuring offline KaTeX and multi-tiered sandbox isolation.', 'Introduction to the TYYOJ algorithmic competitive programming platform.')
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
