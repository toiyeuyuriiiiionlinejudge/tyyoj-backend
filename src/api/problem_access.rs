//! Context resolution at the API boundary. A statement grant is never a source grant.
use super::{contests, problem_meta};
use crate::permissions::AuthUser;
use serde::Serialize;
use sqlx::{PgPool, Row, postgres::PgRow};

#[derive(Serialize)]
pub struct Context {
    #[serde(rename = "type")]
    kind: &'static str,
    pub contest_id: Option<i32>,
    pub contest_key: Option<String>,
    organization_slug: Option<String>,
    name: Option<String>,
    can_view: bool,
    pub can_submit: bool,
}

pub struct Access {
    pub available: Vec<Context>,
    selected: Option<usize>,
}
impl Access {
    pub fn current(&self) -> Option<&Context> {
        self.selected.map(|i| &self.available[i])
    }
    pub fn ambiguous(&self) -> bool {
        self.selected.is_none() && self.available.len() > 1
    }
    pub fn denied(&self) -> bool {
        self.available.is_empty() || (self.selected.is_none() && !self.ambiguous())
    }
}

pub async fn resolve(
    pool: &PgPool,
    p: &PgRow,
    viewer: Option<&AuthUser>,
    key: Option<&str>,
    cid: Option<i32>,
    practice: bool,
) -> Access {
    let pid: i32 = p.get("id");
    let mut available = vec![];
    let mut selected = None;
    let explicit = key.is_some() || cid.is_some();
    let banned = if let Some(u) = viewer {
        u.is_banned || problem_meta::is_user_banned_from_problem(pool, pid, u.id).await
    } else {
        false
    };
    let org: Option<i64> = p.get("organization_id");
    let org_private: bool = p.get("is_organization_private");
    if !banned
        && problem_meta::can_user_view_problem(
            pool,
            pid,
            p.get("is_public"),
            p.get("author_id"),
            org_private,
            org,
            p.get("publish_date"),
            viewer,
        )
        .await
    {
        let slug = if org_private {
            sqlx::query_scalar("SELECT slug FROM organizations WHERE id=$1")
                .bind(org)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        available.push(Context {
            kind: if org_private {
                "organization"
            } else {
                "practice"
            },
            contest_id: None,
            contest_key: None,
            organization_slug: slug,
            name: None,
            can_view: true,
            can_submit: viewer.is_some(),
        });
        if !explicit {
            selected = Some(0);
        }
    }
    if let Some(u) = viewer
        && !banned
    {
        let rows=sqlx::query(r#"
          SELECT c.id,c.key,c.name,
            ($3 OR EXISTS (SELECT FROM contest_authors WHERE contest_id=c.id AND user_id=$2)
                OR EXISTS (SELECT FROM contest_curators WHERE contest_id=c.id AND user_id=$2)
                OR EXISTS (SELECT FROM contest_testers WHERE contest_id=c.id AND user_id=$2)
                OR (c.organization_id IS NOT NULL AND ($4
                    OR EXISTS (SELECT FROM organization_admins WHERE organization_id=c.organization_id AND user_id=$2)
                    OR EXISTS (SELECT FROM organization_members WHERE organization_id=c.organization_id AND user_id=$2 AND is_admin)))) AS staff,
            active_participant(c.id,$2) AND now()>=coalesce(r.participation_start_time,c.start_time)
              AND now()>=c.start_time AS registered,
            NOT coalesce(r.spectate,true) AND (c.locked_after IS NULL OR now()<=c.locked_after)
              AND now()<=CASE WHEN r.is_virtual THEN r.virtual_start_time+(c.end_time-c.start_time) ELSE c.end_time END
              AND (c.time_limit_seconds IS NULL OR now()<=coalesce(r.participation_start_time,r.virtual_start_time,c.start_time)+make_interval(secs=>c.time_limit_seconds))
              AND (cp.max_submissions IS NULL OR cp.max_submissions<=0 OR cp.max_submissions>(SELECT count(*) FROM submissions WHERE user_id=$2 AND problem_id=$1 AND contest_id=c.id)) AS can_submit
          FROM contest_problems cp JOIN contests c ON c.id=cp.contest_id
          LEFT JOIN contest_registrations r ON r.contest_id=c.id AND r.user_id=$2
          WHERE cp.problem_id=$1 AND c.deleted_at IS NULL ORDER BY c.id
        "#).bind(pid).bind(u.id).bind(contests::is_contest_site_admin(u)).bind(super::organizations::is_org_site_admin(u)).fetch_all(pool).await.unwrap_or_default();
        for row in rows {
            let id = row.get("id");
            let ck: String = row.get("key");
            let staff = row.get::<bool, _>("staff");
            if !row.get::<bool, _>("registered") && !staff {
                continue;
            }
            if explicit && key.is_none_or(|k| k == ck) && cid.is_none_or(|c| c == id) {
                selected = Some(available.len());
            }
            available.push(Context {
                kind: "contest",
                contest_id: Some(id),
                contest_key: Some(ck),
                organization_slug: None,
                name: row.get("name"),
                can_view: true,
                can_submit: staff || row.get::<Option<bool>, _>("can_submit") == Some(true),
            });
        }
    }
    if (explicit && selected.is_none()) || (practice && (explicit || selected.is_none())) {
        available.clear();
        selected = None;
    }
    if !explicit && !practice && available.len() == 1 {
        selected = Some(0);
    }
    Access {
        available,
        selected,
    }
}

pub async fn submission_scope(
    pool: &PgPool,
    pid: i32,
    cid: Option<i32>,
    user: Option<&AuthUser>,
) -> bool {
    sqlx::query_scalar("SELECT submission_scope($1,$2,$3)")
        .bind(pid)
        .bind(cid)
        .bind(user.map(|u| u.id))
        .fetch_one(pool)
        .await
        .unwrap_or(false)
}
