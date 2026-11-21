use crate::auth::hash_password;
use sqlx::{PgPool, Row};
use tracing::info;

pub async fn seed_database(pool: &PgPool) -> Result<(), Box<dyn std::error::Error>> {
    info!("Seeding TYYOJ database (demo.json, languages, navbar)...");

    // 1. Admin user with known password 'admin' (Argon2 hashed)
    let admin_hash = hash_password("admin").unwrap();
    let row = sqlx::query(
        r#"
        INSERT INTO users (username, email, password_hash, is_active, is_staff, is_superuser)
        VALUES ('admin', 'admin@tyyoj.local', $1, TRUE, TRUE, TRUE)
        ON CONFLICT (username) DO UPDATE
        SET is_staff = TRUE, is_superuser = TRUE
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

    // 3. Languages from language_all.json
    let languages = [
        ("C", "C (GCC 13)", "c", "C", "c_cpp"),
        ("CPP20", "C++20 (GCC 13)", "cpp", "C++", "c_cpp"),
        ("CPP23", "C++23 (GCC 14)", "cpp", "C++", "c_cpp"),
        ("PY3", "Python 3.12", "py3", "Python", "python"),
        ("PYPY3", "PyPy 3.10", "pypy3", "Python", "python"),
        ("JAVA", "Java 21 (OpenJDK)", "java", "Java", "java"),
        ("RUST", "Rust 1.100.0", "rs", "Rust", "rust"),
        ("GO", "Go 1.23", "go", "Go", "golang"),
        ("PAS", "Free Pascal 3.2", "pas", "Pascal", "pascal"),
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
                VALUES ($1, 1, '2 3', '5', 50, TRUE), ($1, 2, '100 200', '300', 50, FALSE)
                ON CONFLICT (id) DO NOTHING
                "#,
            )
            .bind(prob_id)
            .execute(pool)
            .await;
        }
    }

    // 6. Demo Contest: TYYOJ Welcome Contest
    let _ = sqlx::query(
        r#"
        INSERT INTO contests (key, name, description, start_time, end_time, format, is_frozen, is_rated)
        VALUES (
            'tyyoj-round-1',
            'TYYOJ Opening Contest 2026',
            'Welcome to the inaugural Toi Yêu Yuriiiii Online Judge round!',
            NOW() - INTERVAL '1 hour',
            NOW() + INTERVAL '23 hours',
            'tyyoj',
            FALSE,
            TRUE
        )
        ON CONFLICT (key) DO NOTHING
        "#,
    )
    .execute(pool)
    .await?;

    info!("Database seeding completed successfully.");
    Ok(())
}
