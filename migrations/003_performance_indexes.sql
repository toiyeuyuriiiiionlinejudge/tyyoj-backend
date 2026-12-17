-- Additive performance indexes for hot public catalog, leaderboard, and sitemap queries.

CREATE INDEX IF NOT EXISTS idx_blogs_public_feed_order
    ON public.blogs USING btree (is_sticky DESC, is_pinned DESC, publish_after DESC, id DESC)
    WHERE (deleted_at IS NULL AND is_public = TRUE);

CREATE INDEX IF NOT EXISTS idx_judge_blogposttranslation_post_lang
    ON public.judge_blogposttranslation USING btree (blogpost_id, lang);

CREATE INDEX IF NOT EXISTS idx_contests_public_feed
    ON public.contests USING btree (pinned DESC, start_time DESC, id DESC)
    WHERE (deleted_at IS NULL AND is_public = TRUE AND is_private = FALSE AND is_private_users = FALSE AND is_organization_private = FALSE);

CREATE INDEX IF NOT EXISTS idx_judge_contesttranslation_contest_lang
    ON public.judge_contesttranslation USING btree (contest_id, lang);

CREATE INDEX IF NOT EXISTS idx_contest_registrations_contest_active
    ON public.contest_registrations USING btree (contest_id, user_id)
    WHERE (left_at IS NULL AND NOT is_disqualified AND spectate = FALSE);

CREATE INDEX IF NOT EXISTS idx_problems_public_publish_code
    ON public.problems USING btree (publish_date DESC, code ASC)
    WHERE (is_public = TRUE AND is_organization_private = FALSE);

CREATE INDEX IF NOT EXISTS idx_problems_public_rating_code
    ON public.problems USING btree (difficulty_rating DESC NULLS LAST, code ASC)
    WHERE (is_public = TRUE AND is_organization_private = FALSE);

CREATE INDEX IF NOT EXISTS idx_judge_problemtranslation_prob_lang
    ON public.judge_problemtranslation USING btree (problem_id, lang);

CREATE INDEX IF NOT EXISTS idx_users_active_ranking
    ON public.users USING btree (id, userid, username)
    WHERE (is_active = TRUE AND is_banned = FALSE);

CREATE INDEX IF NOT EXISTS idx_users_streak_leaderboard
    ON public.users USING btree (checkin_streak DESC, checkin_best_streak DESC, id)
    WHERE (is_active = TRUE AND is_banned = FALSE);

CREATE INDEX IF NOT EXISTS idx_profiles_listed_points
    ON public.profiles USING btree (points DESC NULLS LAST, user_id)
    WHERE (is_unlisted = FALSE);

CREATE INDEX IF NOT EXISTS idx_profiles_listed_rating
    ON public.profiles USING btree (rating DESC NULLS LAST, user_id)
    WHERE (is_unlisted = FALSE);

CREATE INDEX IF NOT EXISTS idx_pvp_matches_finished_recent
    ON public.pvp_matches USING btree (finished_at DESC, id DESC)
    WHERE (status = 'finished');
