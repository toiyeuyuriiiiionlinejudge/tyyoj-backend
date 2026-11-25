#![allow(dead_code)]
use std::collections::HashSet;

pub const CANONICAL_PERMISSIONS: &[&str] = &[
    "edit_all_post",
    "override_comment_lock",
    "see_private_contest",
    "edit_own_contest",
    "edit_all_contest",
    "clone_contest",
    "moss_contest",
    "contest_rating",
    "contest_access_code",
    "create_private_contest",
    "change_user",
    "view_organization",
    "edit_all_organization",
    "change_submission",
    "see_private_submission",
    "resubmit_other",
    "see_all_submission",
    "edit_own_problem",
    "edit_all_problem",
    "see_private_problem",
    "change_public_visibility",
    "pdf_statement",
    "view_signals",
    "test_problem",
    "download_problem",
    "clone_problem",
    "post_ticket",
    "view_ticket",
    "reply_ticket",
    "manage_ticket",
    "admin_impersonate",
    "manage_api_tokens",
    "manage_judges",
];

pub struct UserRole {
    pub is_superuser: bool,
    pub is_staff: bool,
    pub permissions: HashSet<String>,
}

impl UserRole {
    pub fn has_permission(&self, codename: &str) -> bool {
        if self.is_superuser {
            return true;
        }
        self.permissions.contains(codename)
    }
}
