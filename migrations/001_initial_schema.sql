-- Toi Yeu Yuri Online Judge (TYYOJ) — Initial PostgreSQL 17 Schema
-- Consolidated schema baseline for sqlx::migrate!("./migrations").

SET check_function_bodies = false;

--
-- PostgreSQL database dump
--

--
-- Name: pgcrypto; Type: EXTENSION; Schema: -; Owner: -
--

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;

--
-- Name: unaccent; Type: EXTENSION; Schema: -; Owner: -
--

CREATE EXTENSION IF NOT EXISTS unaccent WITH SCHEMA public;

--
-- Name: active_participant(integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.active_participant(cid integer, viewer integer) RETURNS boolean
    LANGUAGE plpgsql STABLE
    AS $$
BEGIN
 RETURN EXISTS (
  SELECT FROM contest_registrations r JOIN contests c ON c.id=r.contest_id
  JOIN users u ON u.id=r.user_id
  WHERE r.contest_id=cid AND r.user_id=viewer AND c.deleted_at IS NULL
    AND NOT u.is_banned AND r.left_at IS NULL AND NOT r.is_disqualified
    AND (NOT c.is_private_users OR EXISTS (SELECT FROM contest_private_users WHERE contest_id=cid AND user_id=viewer))
    AND (NOT c.is_organization_private OR
         EXISTS(SELECT FROM organization_members WHERE organization_id=c.organization_id AND user_id=viewer)
         OR EXISTS(SELECT FROM organization_admins WHERE organization_id=c.organization_id AND user_id=viewer))
    AND NOT EXISTS (SELECT FROM contest_banned_users WHERE contest_id=cid AND user_id=viewer)
    AND NOT EXISTS (SELECT FROM contest_anticheat_bans WHERE contest_id=cid AND user_id=viewer AND is_active AND banned_until>now())
 );
END $$;

--
-- Name: advance_url_revision(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.advance_url_revision() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
 UPDATE url_revision SET revision=revision+1 WHERE singleton;
 RETURN NULL;
END $$;

--
-- Name: generate_group_shortname(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.generate_group_shortname() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE base text; suffix integer := 1;
BEGIN
    IF NEW.shortname IS NULL THEN
        base := trim(both '-' FROM left(regexp_replace(lower(unaccent(NEW.name)), '[^a-z0-9]+','-','g'),86));
        IF base='' THEN base := 'group'; END IF;
        NEW.shortname := base;
        WHILE EXISTS (SELECT FROM problem_groups WHERE shortname=NEW.shortname) LOOP
            suffix := suffix + 1;
            NEW.shortname := base || '-' || suffix;
        END LOOP;
    END IF;
    RETURN NEW;
END $$;

--
-- Name: guard_immutable_entity_hex64_id(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.guard_immutable_entity_hex64_id() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    col_name text := TG_ARGV[0];
BEGIN
    IF (to_jsonb(OLD)->>col_name) IS DISTINCT FROM (to_jsonb(NEW)->>col_name) THEN
        RAISE EXCEPTION 'immutable %', col_name;
    END IF;
    RETURN NEW;
END $$;

--
-- Name: guard_problem_identity(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.guard_problem_identity() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        IF NOT EXISTS (SELECT FROM problem_identity WHERE uid=NEW.uid AND problem_id=NEW.id) THEN
            INSERT INTO problem_identity(uid,problem_id) VALUES(NEW.uid,NEW.id);
        END IF;
    ELSIF TG_TABLE_NAME='problem_identity' THEN RAISE EXCEPTION 'reserved problem identity';
    ELSIF OLD.uid IS DISTINCT FROM NEW.uid
       OR OLD.id IS DISTINCT FROM NEW.id THEN
        RAISE EXCEPTION 'immutable problem identity';
    END IF;
    RETURN NEW;
END $$;

--
-- Name: log_contest_transition(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.log_contest_transition() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    INSERT INTO contest_membership_events(contest_id,user_id,event)
    VALUES (NEW.contest_id,NEW.user_id,CASE WHEN NEW.left_at IS NULL THEN 'rejoin' ELSE 'leave' END);
    RETURN NEW;
END $$;

--
-- Name: remember_shortname(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.remember_shortname() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE previous text := to_jsonb(OLD)->>TG_ARGV[0];
BEGIN
 IF TG_OP='DELETE' OR previous IS DISTINCT FROM (to_jsonb(NEW)->>TG_ARGV[0]) THEN
   INSERT INTO released_shortnames VALUES(TG_TABLE_NAME,previous) ON CONFLICT DO NOTHING;
 END IF;
 RETURN NULL;
END $$;

--
-- Name: submission_scope(integer, integer, integer); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.submission_scope(pid integer, cid integer, viewer integer) RETURNS boolean
    LANGUAGE sql STABLE
    AS $$
 SELECT EXISTS (
 SELECT FROM problems p WHERE p.id=pid AND (
    p.author_id=viewer
    OR EXISTS(SELECT FROM problem_authors WHERE problem_id=pid AND user_id=viewer)
    OR EXISTS(SELECT FROM problem_curators WHERE problem_id=pid AND user_id=viewer)
    OR (cid IS NOT NULL AND (
        EXISTS(SELECT FROM contest_authors WHERE contest_id=cid AND user_id=viewer)
        OR EXISTS(SELECT FROM contest_curators WHERE contest_id=cid AND user_id=viewer)
        OR EXISTS(SELECT FROM contest_testers WHERE contest_id=cid AND user_id=viewer)
        OR EXISTS(SELECT FROM contests c JOIN organization_admins a ON a.organization_id=c.organization_id WHERE c.id=cid AND a.user_id=viewer)))
    OR (NOT EXISTS(SELECT FROM problem_banned_users WHERE problem_id=pid AND user_id=viewer) AND
      CASE WHEN cid IS NULL THEN
        (p.is_public AND NOT p.is_organization_private AND p.publish_date<=now())
        OR EXISTS(SELECT FROM problem_testers WHERE problem_id=pid AND user_id=viewer)
        OR (p.is_organization_private AND p.publish_date<=now() AND (
            EXISTS(SELECT FROM organization_members WHERE organization_id=p.organization_id AND user_id=viewer)
            OR EXISTS(SELECT FROM organization_admins WHERE organization_id=p.organization_id AND user_id=viewer)))
      ELSE EXISTS(SELECT FROM contest_problems cp JOIN contests c ON c.id=cp.contest_id
        WHERE cp.problem_id=pid AND c.id=cid AND c.deleted_at IS NULL AND c.start_time<=now()
        AND (active_participant(cid,viewer) OR (
        c.is_public AND NOT c.is_private AND NOT c.is_private_users AND NOT c.is_organization_private
        AND c.access_code='' AND p.is_public AND NOT p.is_organization_private AND p.publish_date<=now()
        AND NOT EXISTS(SELECT FROM contest_registrations WHERE contest_id=cid AND user_id=viewer))))
      END)
 ));
$$;

--
-- Name: sync_problem_group(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.sync_problem_group() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
 IF TG_TABLE_NAME='problem_groups' THEN
    UPDATE problems SET problem_group=NEW.name WHERE problem_group_id=NEW.id;
 ELSIF (TG_OP='INSERT' AND NEW.problem_group_id IS NOT NULL)
    OR (TG_OP='UPDATE' AND NEW.problem_group_id IS DISTINCT FROM OLD.problem_group_id) THEN
    NEW.problem_group := coalesce((SELECT name FROM problem_groups WHERE id=NEW.problem_group_id),'');
 ELSIF TG_OP='INSERT' OR NEW.problem_group IS DISTINCT FROM OLD.problem_group THEN
    IF btrim(NEW.problem_group)<>'' THEN
        INSERT INTO problem_groups(name) VALUES(NEW.problem_group) ON CONFLICT(name) DO NOTHING;
    END IF;
    NEW.problem_group_id := (SELECT id FROM problem_groups WHERE name=NEW.problem_group);
 END IF;
 RETURN NEW;
END $$;

--
-- Name: admin_audit_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_audit_logs (
    id bigint NOT NULL,
    audit_id character varying(32) NOT NULL,
    actor_user_id bigint,
    actor_username character varying(150) DEFAULT ''::character varying NOT NULL,
    actor_role character varying(32) DEFAULT ''::character varying NOT NULL,
    client_ip character varying(64) DEFAULT ''::character varying NOT NULL,
    action character varying(24) NOT NULL,
    entity_type character varying(64) NOT NULL,
    entity_id character varying(128) NOT NULL,
    entity_label text DEFAULT ''::text NOT NULL,
    summary text NOT NULL,
    before_snapshot jsonb,
    after_snapshot jsonb,
    changed_fields jsonb DEFAULT '[]'::jsonb NOT NULL,
    revertible boolean DEFAULT false NOT NULL,
    reverted_from_audit_id character varying(32),
    metadata_json jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_admin_audit_logs_action CHECK (((action)::text = ANY ((ARRAY['create'::character varying, 'update'::character varying, 'delete'::character varying, 'revert'::character varying])::text[])))
);

--
-- Name: admin_audit_logs_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.admin_audit_logs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: admin_audit_logs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.admin_audit_logs_id_seq OWNED BY public.admin_audit_logs.id;

--
-- Name: audit_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_logs (
    id integer NOT NULL,
    actor_id integer NOT NULL,
    action character varying(100) NOT NULL,
    target_type character varying(50) NOT NULL,
    target_id integer,
    details jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: audit_logs_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.audit_logs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: audit_logs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.audit_logs_id_seq OWNED BY public.audit_logs.id;

--
-- Name: auth_groups; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.auth_groups (
    id integer NOT NULL,
    name character varying(150) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: auth_groups_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.auth_groups_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: auth_groups_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.auth_groups_id_seq OWNED BY public.auth_groups.id;

--
-- Name: blog_post_authors; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.blog_post_authors (
    blog_id integer NOT NULL,
    user_id integer NOT NULL,
    author_order integer DEFAULT 0 NOT NULL
);

--
-- Name: blog_post_tags; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.blog_post_tags (
    blog_id integer NOT NULL,
    tag_id integer NOT NULL
);

--
-- Name: blog_tags; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.blog_tags (
    id integer NOT NULL,
    slug character varying(100) NOT NULL,
    name character varying(100) NOT NULL,
    name_vi character varying(100) DEFAULT ''::character varying NOT NULL,
    description text DEFAULT ''::text NOT NULL
);

--
-- Name: blog_tags_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.blog_tags_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: blog_tags_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.blog_tags_id_seq OWNED BY public.blog_tags.id;

--
-- Name: blogs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.blogs (
    id integer NOT NULL,
    user_id integer NOT NULL,
    slug character varying(160) NOT NULL,
    title character varying(255) NOT NULL,
    summary text DEFAULT ''::text NOT NULL,
    content text NOT NULL,
    organization_id bigint,
    is_public boolean DEFAULT true NOT NULL,
    is_global boolean DEFAULT false NOT NULL,
    is_sticky boolean DEFAULT false NOT NULL,
    is_pinned boolean DEFAULT false NOT NULL,
    publish_after timestamp with time zone DEFAULT now() NOT NULL,
    og_image text DEFAULT ''::text NOT NULL,
    deleted_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: blogs_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.blogs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: blogs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.blogs_id_seq OWNED BY public.blogs.id;

--
-- Name: chat_channel_members; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.chat_channel_members (
    channel_id uuid NOT NULL,
    user_id integer NOT NULL,
    last_read_message_id bigint DEFAULT 0 NOT NULL,
    muted_until timestamp with time zone,
    joined_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: chat_channels; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.chat_channels (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    channel_type character varying(24) NOT NULL,
    channel_key character varying(128) NOT NULL,
    title character varying(160) DEFAULT ''::character varying NOT NULL,
    organization_id integer,
    contest_id integer,
    pvp_match_id uuid,
    is_locked boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_message_at timestamp with time zone,
    CONSTRAINT chk_chat_channels_type CHECK (((channel_type)::text = ANY ((ARRAY['global'::character varying, 'dm'::character varying, 'org'::character varying, 'pvp'::character varying, 'contest'::character varying])::text[])))
);

--
-- Name: chat_message_reactions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.chat_message_reactions (
    message_id bigint NOT NULL,
    user_id integer NOT NULL,
    emoji character varying(32) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: chat_messages; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.chat_messages (
    id bigint NOT NULL,
    channel_id uuid NOT NULL,
    sender_user_id integer,
    visibility character varying(24) DEFAULT 'public'::character varying NOT NULL,
    clarification_owner_id integer,
    reply_to_message_id bigint,
    content text DEFAULT ''::text NOT NULL,
    attachment_media_id character varying(128),
    attachment_url text,
    attachment_width integer DEFAULT 0 NOT NULL,
    attachment_height integer DEFAULT 0 NOT NULL,
    attachment_is_animated boolean DEFAULT false NOT NULL,
    is_pinned boolean DEFAULT false NOT NULL,
    pinned_by_user_id integer,
    edited_at timestamp with time zone,
    deleted_at timestamp with time zone,
    deleted_by_user_id integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_chat_messages_visibility CHECK (((visibility)::text = ANY ((ARRAY['public'::character varying, 'announcement'::character varying, 'clarification'::character varying])::text[])))
);

--
-- Name: chat_messages_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.chat_messages_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: chat_messages_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.chat_messages_id_seq OWNED BY public.chat_messages.id;

--
-- Name: chat_mutes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.chat_mutes (
    id bigint NOT NULL,
    user_id integer NOT NULL,
    channel_id uuid,
    muted_by_user_id integer,
    reason text DEFAULT ''::text NOT NULL,
    expires_at timestamp with time zone,
    lifted_at timestamp with time zone,
    lifted_by_user_id integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: chat_mutes_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.chat_mutes_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: chat_mutes_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.chat_mutes_id_seq OWNED BY public.chat_mutes.id;

--
-- Name: chat_user_blocks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.chat_user_blocks (
    blocker_user_id integer NOT NULL,
    blocked_user_id integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_chat_blocks_no_self CHECK ((blocker_user_id <> blocked_user_id))
);

--
-- Name: cloudflared_config; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cloudflared_config (
    id smallint DEFAULT 1 NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    auth_mode character varying(16) DEFAULT 'token'::character varying NOT NULL,
    tunnel_token_encrypted text DEFAULT ''::text NOT NULL,
    credentials_json_encrypted text DEFAULT ''::text NOT NULL,
    tunnel_id character varying(128) DEFAULT ''::character varying NOT NULL,
    protocol character varying(16) DEFAULT 'auto'::character varying NOT NULL,
    edge_ip_version character varying(8) DEFAULT 'auto'::character varying NOT NULL,
    ha_connections smallint DEFAULT 4 NOT NULL,
    loglevel character varying(16) DEFAULT 'info'::character varying NOT NULL,
    transport_loglevel character varying(16) DEFAULT 'warn'::character varying NOT NULL,
    metrics_enabled boolean DEFAULT true NOT NULL,
    metrics_port integer DEFAULT 2000 NOT NULL,
    no_autoupdate boolean DEFAULT true NOT NULL,
    grace_period_seconds integer DEFAULT 30 NOT NULL,
    retries integer DEFAULT 5 NOT NULL,
    warp_routing_enabled boolean DEFAULT false NOT NULL,
    connect_timeout_seconds integer DEFAULT 30 NOT NULL,
    tls_timeout_seconds integer DEFAULT 10 NOT NULL,
    tcp_keepalive_seconds integer DEFAULT 30 NOT NULL,
    keepalive_connections integer DEFAULT 100 NOT NULL,
    keepalive_timeout_seconds integer DEFAULT 90 NOT NULL,
    no_tls_verify boolean DEFAULT false NOT NULL,
    origin_server_name character varying(255) DEFAULT ''::character varying NOT NULL,
    http_host_header character varying(255) DEFAULT ''::character varying NOT NULL,
    disable_chunked_encoding boolean DEFAULT false NOT NULL,
    proxy_address character varying(64) DEFAULT '127.0.0.1'::character varying NOT NULL,
    ingress_rules jsonb DEFAULT '[{"path": "", "service": "http://tyyoj-nginx:7729", "hostname": ""}]'::jsonb NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT cloudflared_config_auth_mode_check CHECK (((auth_mode)::text = ANY ((ARRAY['token'::character varying, 'credentials'::character varying])::text[]))),
    CONSTRAINT cloudflared_config_connect_timeout_seconds_check CHECK (((connect_timeout_seconds >= 1) AND (connect_timeout_seconds <= 300))),
    CONSTRAINT cloudflared_config_edge_ip_version_check CHECK (((edge_ip_version)::text = ANY ((ARRAY['auto'::character varying, '4'::character varying, '6'::character varying])::text[]))),
    CONSTRAINT cloudflared_config_grace_period_seconds_check CHECK (((grace_period_seconds >= 1) AND (grace_period_seconds <= 300))),
    CONSTRAINT cloudflared_config_ha_connections_check CHECK (((ha_connections >= 1) AND (ha_connections <= 8))),
    CONSTRAINT cloudflared_config_id_check CHECK ((id = 1)),
    CONSTRAINT cloudflared_config_keepalive_connections_check CHECK (((keepalive_connections >= 1) AND (keepalive_connections <= 10000))),
    CONSTRAINT cloudflared_config_keepalive_timeout_seconds_check CHECK (((keepalive_timeout_seconds >= 1) AND (keepalive_timeout_seconds <= 600))),
    CONSTRAINT cloudflared_config_loglevel_check CHECK (((loglevel)::text = ANY ((ARRAY['debug'::character varying, 'info'::character varying, 'warn'::character varying, 'error'::character varying, 'fatal'::character varying])::text[]))),
    CONSTRAINT cloudflared_config_metrics_port_check CHECK (((metrics_port >= 1024) AND (metrics_port <= 65535))),
    CONSTRAINT cloudflared_config_protocol_check CHECK (((protocol)::text = ANY ((ARRAY['auto'::character varying, 'quic'::character varying, 'http2'::character varying])::text[]))),
    CONSTRAINT cloudflared_config_retries_check CHECK (((retries >= 0) AND (retries <= 100))),
    CONSTRAINT cloudflared_config_tcp_keepalive_seconds_check CHECK (((tcp_keepalive_seconds >= 1) AND (tcp_keepalive_seconds <= 600))),
    CONSTRAINT cloudflared_config_tls_timeout_seconds_check CHECK (((tls_timeout_seconds >= 1) AND (tls_timeout_seconds <= 120))),
    CONSTRAINT cloudflared_config_transport_loglevel_check CHECK (((transport_loglevel)::text = ANY ((ARRAY['debug'::character varying, 'info'::character varying, 'warn'::character varying, 'error'::character varying, 'fatal'::character varying])::text[])))
);

--
-- Name: comments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.comments (
    id integer NOT NULL,
    user_id integer NOT NULL,
    problem_id integer,
    blog_id integer,
    target_type character varying(32) DEFAULT 'blog'::character varying NOT NULL,
    target_id integer,
    parent_id integer,
    body text NOT NULL,
    score integer DEFAULT 0 NOT NULL,
    is_locked boolean DEFAULT false NOT NULL,
    deleted_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: comments_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.comments_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: comments_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.comments_id_seq OWNED BY public.comments.id;

--
-- Name: contest_announcements; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_announcements (
    id bigint NOT NULL,
    contest_id bigint NOT NULL,
    title character varying(255) NOT NULL,
    content text DEFAULT ''::text NOT NULL,
    date timestamp with time zone DEFAULT now() NOT NULL,
    author_id bigint
);

--
-- Name: contest_announcements_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.contest_announcements_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: contest_announcements_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.contest_announcements_id_seq OWNED BY public.contest_announcements.id;

--
-- Name: contest_anticheat_bans; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_anticheat_bans (
    id integer NOT NULL,
    contest_id integer NOT NULL,
    user_id integer NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    flag_count integer DEFAULT 0 NOT NULL,
    banned_at timestamp with time zone DEFAULT now() NOT NULL,
    banned_until timestamp with time zone NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    unbanned_at timestamp with time zone,
    unbanned_by integer
);

--
-- Name: contest_anticheat_bans_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.contest_anticheat_bans_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: contest_anticheat_bans_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.contest_anticheat_bans_id_seq OWNED BY public.contest_anticheat_bans.id;

--
-- Name: contest_anticheat_flags; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_anticheat_flags (
    id integer NOT NULL,
    contest_id integer NOT NULL,
    problem_id integer NOT NULL,
    submission_id integer NOT NULL,
    matched_submission_id integer NOT NULL,
    user_id integer NOT NULL,
    matched_user_id integer NOT NULL,
    language character varying(32) DEFAULT ''::character varying NOT NULL,
    similarity double precision NOT NULL,
    matched_fingerprints integer DEFAULT 0 NOT NULL,
    status character varying(24) DEFAULT 'open'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    reviewed_at timestamp with time zone,
    reviewed_by integer,
    CONSTRAINT contest_anticheat_flags_similarity_check CHECK (((similarity >= (0.0)::double precision) AND (similarity <= (1.0)::double precision))),
    CONSTRAINT contest_anticheat_flags_status_check CHECK (((status)::text = ANY ((ARRAY['open'::character varying, 'dismissed'::character varying, 'confirmed'::character varying])::text[])))
);

--
-- Name: contest_anticheat_flags_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.contest_anticheat_flags_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: contest_anticheat_flags_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.contest_anticheat_flags_id_seq OWNED BY public.contest_anticheat_flags.id;

--
-- Name: contest_authors; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_authors (
    contest_id bigint NOT NULL,
    user_id bigint NOT NULL
);

--
-- Name: contest_banned_judges; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_banned_judges (
    contest_id bigint NOT NULL,
    judge_id bigint NOT NULL
);

--
-- Name: contest_banned_users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_banned_users (
    contest_id bigint NOT NULL,
    user_id bigint NOT NULL
);

--
-- Name: contest_clarifications; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_clarifications (
    id bigint NOT NULL,
    contest_id bigint NOT NULL,
    problem_id bigint,
    author_id bigint NOT NULL,
    question text NOT NULL,
    answer text,
    answered_by bigint,
    is_public boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    answered_at timestamp with time zone
);

--
-- Name: contest_clarifications_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.contest_clarifications_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: contest_clarifications_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.contest_clarifications_id_seq OWNED BY public.contest_clarifications.id;

--
-- Name: contest_curators; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_curators (
    contest_id bigint NOT NULL,
    user_id bigint NOT NULL
);

--
-- Name: contest_excluded_ratings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_excluded_ratings (
    contest_id bigint NOT NULL,
    user_id bigint NOT NULL
);

--
-- Name: contest_membership_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_membership_events (
    id bigint NOT NULL,
    contest_id integer NOT NULL,
    user_id integer NOT NULL,
    event text NOT NULL,
    occurred_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT contest_membership_events_event_check CHECK ((event = ANY (ARRAY['leave'::text, 'rejoin'::text])))
);

--
-- Name: contest_membership_events_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.contest_membership_events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: contest_membership_events_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.contest_membership_events_id_seq OWNED BY public.contest_membership_events.id;

--
-- Name: contest_private_users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_private_users (
    contest_id bigint NOT NULL,
    user_id bigint NOT NULL
);

--
-- Name: contest_problems; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_problems (
    contest_id integer NOT NULL,
    problem_id integer NOT NULL,
    letter character varying(10) NOT NULL,
    label character varying(16) DEFAULT ''::character varying NOT NULL,
    order_index integer DEFAULT 0 NOT NULL,
    points double precision DEFAULT 100.0 NOT NULL,
    partial boolean DEFAULT true NOT NULL,
    is_pretested boolean DEFAULT false NOT NULL,
    max_submissions integer,
    output_prefix_override integer DEFAULT 0 NOT NULL
);

--
-- Name: contest_registrations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_registrations (
    id integer NOT NULL,
    contest_id integer NOT NULL,
    user_id integer NOT NULL,
    is_virtual boolean DEFAULT false NOT NULL,
    virtual_start_time timestamp with time zone,
    participation_start_time timestamp with time zone,
    spectate boolean DEFAULT false NOT NULL,
    is_disqualified boolean DEFAULT false NOT NULL,
    rating_delta integer,
    organization_id bigint,
    registered_at timestamp with time zone DEFAULT now() NOT NULL,
    left_at timestamp with time zone,
    leave_count integer DEFAULT 0 NOT NULL,
    last_rejoined_at timestamp with time zone,
    CONSTRAINT contest_registrations_leave_count_check CHECK ((leave_count >= 0))
);

--
-- Name: contest_registrations_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.contest_registrations_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: contest_registrations_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.contest_registrations_id_seq OWNED BY public.contest_registrations.id;

--
-- Name: contest_scoreboard_viewers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_scoreboard_viewers (
    contest_id bigint NOT NULL,
    user_id bigint NOT NULL
);

--
-- Name: contest_testers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contest_testers (
    contest_id bigint NOT NULL,
    user_id bigint NOT NULL
);

--
-- Name: contests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.contests (
    id integer NOT NULL,
    key character varying(50) NOT NULL,
    name character varying(255) NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    summary text DEFAULT ''::text NOT NULL,
    tags text[] DEFAULT ARRAY[]::text[] NOT NULL,
    start_time timestamp with time zone NOT NULL,
    end_time timestamp with time zone NOT NULL,
    time_limit_seconds double precision,
    format character varying(50) DEFAULT 'tyyoj'::character varying NOT NULL,
    format_name character varying(32) DEFAULT 'default'::character varying NOT NULL,
    format_config jsonb DEFAULT '{}'::jsonb NOT NULL,
    is_frozen boolean DEFAULT false NOT NULL,
    frozen_last_minutes integer DEFAULT 0 NOT NULL,
    freeze_time timestamp with time zone,
    points_precision smallint DEFAULT 3 NOT NULL,
    is_rated boolean DEFAULT true NOT NULL,
    run_pretests_only boolean DEFAULT false NOT NULL,
    enable_pretests boolean DEFAULT false NOT NULL,
    auto_system_test boolean DEFAULT true NOT NULL,
    system_test_pretest_passed_only boolean DEFAULT true NOT NULL,
    count_pretest_points boolean DEFAULT true NOT NULL,
    system_test_status character varying(24) DEFAULT 'idle'::character varying NOT NULL,
    system_test_started_at timestamp with time zone,
    system_test_finished_at timestamp with time zone,
    system_test_total integer DEFAULT 0 NOT NULL,
    system_test_completed integer DEFAULT 0 NOT NULL,
    show_resource_usage boolean DEFAULT true NOT NULL,
    use_clarifications boolean DEFAULT true NOT NULL,
    enable_team_formation boolean DEFAULT false NOT NULL,
    allow_list_participants boolean DEFAULT false NOT NULL,
    scoreboard_visibility character varying(16) DEFAULT 'contest'::character varying NOT NULL,
    scoreboard_cache_duration integer DEFAULT 0 NOT NULL,
    hide_problem_tags boolean DEFAULT false NOT NULL,
    hide_problem_authors boolean DEFAULT false NOT NULL,
    show_short_display boolean DEFAULT false NOT NULL,
    use_rating_floor boolean DEFAULT false NOT NULL,
    rating_floor integer,
    rate_all boolean DEFAULT false NOT NULL,
    rate_exclude_after_window boolean DEFAULT false NOT NULL,
    rate_disqualified boolean DEFAULT false NOT NULL,
    is_public boolean DEFAULT false NOT NULL,
    is_private boolean DEFAULT false NOT NULL,
    is_private_users boolean DEFAULT false NOT NULL,
    is_organization_private boolean DEFAULT false NOT NULL,
    organization_id bigint,
    access_code character varying(64) DEFAULT ''::character varying NOT NULL,
    ranking_access_code character varying(64) DEFAULT ''::character varying NOT NULL,
    is_official boolean DEFAULT false NOT NULL,
    official_ranking_csv text DEFAULT ''::text NOT NULL,
    og_image text DEFAULT ''::text NOT NULL,
    logo_override_image text DEFAULT ''::text NOT NULL,
    pinned boolean DEFAULT false NOT NULL,
    disallow_common_name boolean DEFAULT false NOT NULL,
    max_team_size integer,
    disallow_virtual boolean DEFAULT false NOT NULL,
    contest_lock timestamp with time zone,
    locked_after timestamp with time zone,
    registration_start timestamp with time zone,
    registration_end timestamp with time zone,
    lock_external_chat boolean DEFAULT true NOT NULL,
    contest_chat_mode character varying(24) DEFAULT 'clarification_only'::character varying NOT NULL,
    deleted_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    contestid character(64) DEFAULT encode(public.gen_random_bytes(32), 'hex'::text) NOT NULL,
    anticheat_enabled boolean DEFAULT true NOT NULL,
    anticheat_auto_ban boolean DEFAULT false NOT NULL,
    anticheat_similarity_threshold double precision DEFAULT 0.85 NOT NULL,
    anticheat_flag_threshold integer DEFAULT 3 NOT NULL,
    anticheat_ban_duration_minutes integer DEFAULT 60 NOT NULL,
    testcase_visibility character varying(32) DEFAULT 'inherit'::character varying NOT NULL,
    CONSTRAINT chk_contests_chat_mode CHECK (((contest_chat_mode)::text = ANY ((ARRAY['clarification_only'::character varying, 'open'::character varying])::text[]))),
    CONSTRAINT chk_contests_points_precision CHECK (((points_precision >= 0) AND (points_precision <= 6))),
    CONSTRAINT chk_contests_scoreboard_visibility CHECK (((scoreboard_visibility)::text = ANY ((ARRAY['contest'::character varying, 'public'::character varying, 'users'::character varying])::text[]))),
    CONSTRAINT chk_contests_system_test_status CHECK (((system_test_status)::text = ANY ((ARRAY['idle'::character varying, 'pending'::character varying, 'running'::character varying, 'completed'::character varying, 'failed'::character varying])::text[]))),
    CONSTRAINT chk_contests_testcase_visibility CHECK (((testcase_visibility)::text = ANY ((ARRAY['inherit'::character varying, 'summary_only'::character varying, 'subtask_only'::character varying, 'case_verdict_only'::character varying, 'full_detail'::character varying])::text[]))),
    CONSTRAINT contests_contestid_format CHECK ((contestid ~ '^[0-9a-f]{64}$'::text))
);

--
-- Name: contests_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.contests_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: contests_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.contests_id_seq OWNED BY public.contests.id;

--
-- Name: group_permissions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.group_permissions (
    group_id integer NOT NULL,
    permission_id integer NOT NULL
);

--
-- Name: ide_cloud_files; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ide_cloud_files (
    id bigint NOT NULL,
    user_id bigint NOT NULL,
    folder character varying(80) DEFAULT ''::character varying NOT NULL,
    filename character varying(120) NOT NULL,
    language character varying(32) NOT NULL,
    source_code text DEFAULT ''::text NOT NULL,
    testcases_json jsonb DEFAULT '[]'::jsonb NOT NULL,
    is_pinned boolean DEFAULT false NOT NULL,
    size_bytes integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: ide_cloud_files_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.ide_cloud_files_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: ide_cloud_files_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.ide_cloud_files_id_seq OWNED BY public.ide_cloud_files.id;

--
-- Name: judge_blogposttranslation; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.judge_blogposttranslation (
    id integer NOT NULL,
    blogpost_id integer NOT NULL,
    lang character varying(10) NOT NULL,
    title character varying(255) NOT NULL,
    content text DEFAULT ''::text NOT NULL,
    summary text DEFAULT ''::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT judge_blogposttranslation_lang_check CHECK (((lang)::text = ANY ((ARRAY['vi'::character varying, 'en'::character varying])::text[])))
);

--
-- Name: judge_blogposttranslation_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.judge_blogposttranslation_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: judge_blogposttranslation_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.judge_blogposttranslation_id_seq OWNED BY public.judge_blogposttranslation.id;

--
-- Name: judge_contesttranslation; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.judge_contesttranslation (
    id integer NOT NULL,
    contest_id integer NOT NULL,
    lang character varying(10) NOT NULL,
    name character varying(255) NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    rules text DEFAULT ''::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT judge_contesttranslation_lang_check CHECK (((lang)::text = ANY ((ARRAY['vi'::character varying, 'en'::character varying])::text[])))
);

--
-- Name: judge_contesttranslation_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.judge_contesttranslation_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: judge_contesttranslation_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.judge_contesttranslation_id_seq OWNED BY public.judge_contesttranslation.id;

--
-- Name: judge_judge; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.judge_judge (
    id integer NOT NULL,
    name character varying(100) NOT NULL,
    auth_key character varying(100) NOT NULL,
    auth_key_hash character(64),
    auth_key_prefix character varying(16) DEFAULT ''::character varying NOT NULL,
    is_blocked boolean DEFAULT false NOT NULL,
    online boolean DEFAULT false NOT NULL,
    start_time timestamp with time zone DEFAULT now(),
    ping_ms double precision DEFAULT 1.2 NOT NULL,
    load double precision DEFAULT 0.05 NOT NULL,
    description text DEFAULT 'Primary Linux Sandbox Judge (ptrace/seccomp)'::text NOT NULL,
    storage_roots text DEFAULT '/var/problems'::text NOT NULL,
    grading_slots integer DEFAULT 2 NOT NULL,
    languages jsonb DEFAULT '["c", "cpp", "python3", "rust", "go", "java"]'::jsonb NOT NULL,
    auto_start boolean DEFAULT false NOT NULL,
    container_name character varying(128) DEFAULT ''::character varying NOT NULL,
    auto_start_disabled_by_crash boolean DEFAULT false NOT NULL,
    last_auto_start_at timestamp with time zone,
    last_crash_at timestamp with time zone,
    last_crash_reason text DEFAULT ''::text NOT NULL,
    last_crash_error_id character varying(32) DEFAULT ''::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: judge_judge_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.judge_judge_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: judge_judge_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.judge_judge_id_seq OWNED BY public.judge_judge.id;

--
-- Name: judge_organizationtranslation; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.judge_organizationtranslation (
    id integer NOT NULL,
    organization_id integer NOT NULL,
    lang character varying(10) NOT NULL,
    name character varying(255) NOT NULL,
    about text DEFAULT ''::text NOT NULL,
    notice text DEFAULT ''::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT judge_organizationtranslation_lang_check CHECK (((lang)::text = ANY ((ARRAY['vi'::character varying, 'en'::character varying])::text[])))
);

--
-- Name: judge_organizationtranslation_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.judge_organizationtranslation_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: judge_organizationtranslation_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.judge_organizationtranslation_id_seq OWNED BY public.judge_organizationtranslation.id;

--
-- Name: judge_problemtranslation; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.judge_problemtranslation (
    id integer NOT NULL,
    problem_id integer NOT NULL,
    lang character varying(10) NOT NULL,
    name character varying(255) NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    input_format text DEFAULT ''::text NOT NULL,
    output_format text DEFAULT ''::text NOT NULL,
    constraints text DEFAULT ''::text NOT NULL,
    notes text DEFAULT ''::text NOT NULL,
    editorial text DEFAULT ''::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT judge_problemtranslation_lang_check CHECK (((lang)::text = ANY ((ARRAY['vi'::character varying, 'en'::character varying])::text[])))
);

--
-- Name: judge_problemtranslation_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.judge_problemtranslation_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: judge_problemtranslation_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.judge_problemtranslation_id_seq OWNED BY public.judge_problemtranslation.id;

--
-- Name: languages; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.languages (
    id integer NOT NULL,
    key character varying(50) NOT NULL,
    name character varying(100) NOT NULL,
    short_name character varying(50) NOT NULL,
    common_name character varying(50) NOT NULL,
    ace_mode character varying(50) DEFAULT 'c_cpp'::character varying NOT NULL
);

--
-- Name: languages_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.languages_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: languages_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.languages_id_seq OWNED BY public.languages.id;

--
-- Name: media_files; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.media_files (
    id character(64) NOT NULL,
    uploader_id bigint NOT NULL,
    owner_user_id integer,
    source_context character varying(24) DEFAULT 'admin'::character varying NOT NULL,
    original_filename text NOT NULL,
    stored_path text NOT NULL,
    content_type character varying(255) DEFAULT 'application/octet-stream'::character varying NOT NULL,
    mime_type character varying(64) DEFAULT 'image/webp'::character varying NOT NULL,
    file_size bigint NOT NULL,
    original_size_bytes bigint DEFAULT 0 NOT NULL,
    size_bytes bigint DEFAULT 0 NOT NULL,
    width integer DEFAULT 0 NOT NULL,
    height integer DEFAULT 0 NOT NULL,
    is_animated boolean DEFAULT false NOT NULL,
    sha256_hash character(64) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_media_files_source_context CHECK (((source_context)::text = ANY ((ARRAY['admin'::character varying, 'public_vault'::character varying, 'chat'::character varying])::text[]))),
    CONSTRAINT media_files_file_size_check CHECK ((file_size >= 0)),
    CONSTRAINT media_files_height_check CHECK ((height >= 0)),
    CONSTRAINT media_files_id_hex_check CHECK ((id ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT media_files_original_size_bytes_check CHECK ((original_size_bytes >= 0)),
    CONSTRAINT media_files_size_bytes_check CHECK ((size_bytes >= 0)),
    CONSTRAINT media_files_width_check CHECK ((width >= 0))
);

--
-- Name: misc_config; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.misc_config (
    key character varying(100) NOT NULL,
    value text DEFAULT ''::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: navbar; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.navbar (
    id integer NOT NULL,
    key character varying(50) NOT NULL,
    label character varying(100) NOT NULL,
    path character varying(255) NOT NULL,
    order_num integer NOT NULL
);

--
-- Name: navbar_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.navbar_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: navbar_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.navbar_id_seq OWNED BY public.navbar.id;

--
-- Name: organization_admins; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.organization_admins (
    organization_id bigint NOT NULL,
    user_id bigint NOT NULL
);

--
-- Name: organization_join_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.organization_join_requests (
    id bigint NOT NULL,
    organization_id bigint NOT NULL,
    user_id bigint NOT NULL,
    message text DEFAULT ''::text NOT NULL,
    status character varying(16) DEFAULT 'pending'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    reviewed_by bigint,
    reviewed_at timestamp with time zone,
    CONSTRAINT organization_join_requests_status_check CHECK (((status)::text = ANY ((ARRAY['pending'::character varying, 'approved'::character varying, 'rejected'::character varying])::text[])))
);

--
-- Name: organization_join_requests_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.organization_join_requests_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: organization_join_requests_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.organization_join_requests_id_seq OWNED BY public.organization_join_requests.id;

--
-- Name: organization_members; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.organization_members (
    id integer NOT NULL,
    organization_id integer NOT NULL,
    user_id integer NOT NULL,
    is_admin boolean DEFAULT false NOT NULL,
    joined_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: organization_members_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.organization_members_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: organization_members_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.organization_members_id_seq OWNED BY public.organization_members.id;

--
-- Name: organization_problem_tags; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.organization_problem_tags (
    id bigint NOT NULL,
    organization_id bigint NOT NULL,
    name character varying(64) NOT NULL,
    slug character varying(64) NOT NULL
);

--
-- Name: organization_problem_tags_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.organization_problem_tags_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: organization_problem_tags_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.organization_problem_tags_id_seq OWNED BY public.organization_problem_tags.id;

--
-- Name: organization_quota_grants; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.organization_quota_grants (
    id bigint NOT NULL,
    organization_id bigint NOT NULL,
    start_date date NOT NULL,
    end_date date NOT NULL,
    additional_problems integer DEFAULT 0 NOT NULL,
    additional_storage_gb double precision DEFAULT 0.0 NOT NULL
);

--
-- Name: organization_quota_grants_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.organization_quota_grants_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: organization_quota_grants_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.organization_quota_grants_id_seq OWNED BY public.organization_quota_grants.id;

--
-- Name: organizations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.organizations (
    id integer NOT NULL,
    slug character varying(100) NOT NULL,
    name character varying(255) NOT NULL,
    short_name character varying(32) DEFAULT ''::character varying NOT NULL,
    about text DEFAULT ''::text NOT NULL,
    notice text DEFAULT ''::text NOT NULL,
    logo_override_image text DEFAULT ''::text NOT NULL,
    access_code character varying(64) DEFAULT ''::character varying NOT NULL,
    is_open boolean DEFAULT false NOT NULL,
    is_unlisted boolean DEFAULT false NOT NULL,
    max_size integer,
    max_members integer DEFAULT 100 NOT NULL,
    max_problems integer DEFAULT 50 NOT NULL,
    max_monthly_submissions integer DEFAULT 1000 NOT NULL,
    paid_credit double precision DEFAULT 0.0 NOT NULL,
    current_consumed_credit double precision DEFAULT 0.0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    orgid character(64) DEFAULT encode(public.gen_random_bytes(32), 'hex'::text) NOT NULL,
    CONSTRAINT organizations_orgid_format CHECK ((orgid ~ '^[0-9a-f]{64}$'::text))
);

--
-- Name: organizations_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.organizations_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: organizations_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.organizations_id_seq OWNED BY public.organizations.id;

--
-- Name: permissions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.permissions (
    id integer NOT NULL,
    codename character varying(100) NOT NULL,
    name character varying(255) NOT NULL
);

--
-- Name: permissions_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.permissions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: permissions_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.permissions_id_seq OWNED BY public.permissions.id;

--
-- Name: problem_authors; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.problem_authors (
    problem_id integer NOT NULL,
    user_id integer NOT NULL
);

--
-- Name: problem_banned_users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.problem_banned_users (
    problem_id integer NOT NULL,
    user_id integer NOT NULL
);

--
-- Name: problem_curators; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.problem_curators (
    problem_id integer NOT NULL,
    user_id integer NOT NULL
);

--
-- Name: problem_data; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.problem_data (
    problem_id bigint NOT NULL,
    zip_filename text DEFAULT ''::text NOT NULL,
    zip_size bigint DEFAULT 0 NOT NULL,
    archive_format character varying(32) DEFAULT 'auto'::character varying NOT NULL,
    grader character varying(32) DEFAULT 'standard'::character varying NOT NULL,
    io_method character varying(32) DEFAULT 'standard'::character varying NOT NULL,
    io_input_file character varying(128) DEFAULT ''::character varying NOT NULL,
    io_output_file character varying(128) DEFAULT ''::character varying NOT NULL,
    checker character varying(64) DEFAULT 'standard'::character varying NOT NULL,
    checker_args text DEFAULT ''::text NOT NULL,
    custom_checker_file text DEFAULT ''::text NOT NULL,
    checker_status character varying(32) DEFAULT 'none'::character varying NOT NULL,
    checker_compile_log text DEFAULT ''::text NOT NULL,
    checker_updated_at timestamp with time zone,
    output_limit_length bigint,
    archive_files text[] DEFAULT '{}'::text[] NOT NULL,
    generated_yaml text DEFAULT ''::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_problem_data_archive_format CHECK (((archive_format)::text = ANY ((ARRAY['auto'::character varying, 'themis'::character varying, 'codeforces'::character varying])::text[]))),
    CONSTRAINT chk_problem_data_checker CHECK (((checker)::text = ANY ((ARRAY['standard'::character varying, 'floats'::character varying, 'floatsabs'::character varying, 'floatsrel'::character varying, 'identical'::character varying, 'bridged'::character varying, 'themis'::character varying, 'custom'::character varying])::text[]))),
    CONSTRAINT chk_problem_data_checker_status CHECK (((checker_status)::text = ANY ((ARRAY['none'::character varying, 'compiled'::character varying, 'error'::character varying, 'pending'::character varying])::text[]))),
    CONSTRAINT chk_problem_data_grader CHECK (((grader)::text = ANY ((ARRAY['standard'::character varying, 'interactive'::character varying, 'communication'::character varying, 'signature'::character varying, 'output_only'::character varying, 'bridged'::character varying])::text[]))),
    CONSTRAINT chk_problem_data_io_method CHECK (((io_method)::text = ANY ((ARRAY['standard'::character varying, 'file'::character varying])::text[])))
);

--
-- Name: problem_groups; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.problem_groups (
    id integer NOT NULL,
    name character varying(128) NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    shortname character varying(100) NOT NULL,
    groupid character(64) DEFAULT encode(public.gen_random_bytes(32), 'hex'::text) NOT NULL,
    CONSTRAINT group_shortname_format CHECK (((shortname)::text ~ '^[a-z0-9][a-z0-9_-]*$'::text)),
    CONSTRAINT problem_groups_groupid_format CHECK ((groupid ~ '^[0-9a-f]{64}$'::text))
);

--
-- Name: problem_groups_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.problem_groups_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: problem_groups_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.problem_groups_id_seq OWNED BY public.problem_groups.id;

--
-- Name: problem_identity; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.problem_identity (
    uid character varying(64) NOT NULL,
    problem_id integer NOT NULL,
    issued_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT problem_identity_uid_check CHECK (((uid)::text ~ '^[0-9a-f]{64}$'::text))
);

--
-- Name: problem_testcases; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.problem_testcases (
    id bigint NOT NULL,
    problem_id bigint NOT NULL,
    order_index integer NOT NULL,
    case_type character varying(16) DEFAULT 'normal'::character varying NOT NULL,
    input_file text DEFAULT ''::text NOT NULL,
    output_file text DEFAULT ''::text NOT NULL,
    points double precision DEFAULT 1.0 NOT NULL,
    is_pretest boolean DEFAULT false NOT NULL,
    batch_number integer DEFAULT 0 NOT NULL,
    CONSTRAINT chk_problem_testcases_case_type CHECK (((case_type)::text = ANY ((ARRAY['normal'::character varying, 'batch_start'::character varying, 'batch_end'::character varying])::text[])))
);

--
-- Name: problem_testcases_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.problem_testcases_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: problem_testcases_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.problem_testcases_id_seq OWNED BY public.problem_testcases.id;

--
-- Name: problem_testers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.problem_testers (
    problem_id integer NOT NULL,
    user_id integer NOT NULL
);

--
-- Name: problems; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.problems (
    id integer NOT NULL,
    code character varying(50) NOT NULL,
    name character varying(255) NOT NULL,
    description text NOT NULL,
    time_limit double precision DEFAULT 1.0 NOT NULL,
    memory_limit integer DEFAULT 65536 NOT NULL,
    points integer DEFAULT 100 NOT NULL,
    is_public boolean DEFAULT true NOT NULL,
    author_id integer,
    difficulty_rating integer,
    is_manually_managed boolean DEFAULT false NOT NULL,
    publish_date timestamp with time zone DEFAULT now() NOT NULL,
    is_organization_private boolean DEFAULT false NOT NULL,
    organization_id bigint,
    allow_source_access boolean DEFAULT true NOT NULL,
    submission_source_visibility character varying(32) DEFAULT 'global'::character varying NOT NULL,
    testcase_visibility character varying(32) DEFAULT 'case_verdict_only'::character varying NOT NULL,
    testcase_result_visibility character varying(32) DEFAULT 'all'::character varying NOT NULL,
    allow_view_feedback boolean DEFAULT true NOT NULL,
    allow_full_markdown boolean DEFAULT false NOT NULL,
    pdf_url text DEFAULT ''::text NOT NULL,
    source text DEFAULT ''::text NOT NULL,
    license character varying(64) DEFAULT ''::character varying NOT NULL,
    partial_points boolean DEFAULT true NOT NULL,
    short_circuit boolean DEFAULT false NOT NULL,
    problem_group character varying(128) DEFAULT ''::character varying NOT NULL,
    problem_types text[] DEFAULT '{}'::text[] NOT NULL,
    problem_tags text[] DEFAULT '{}'::text[] NOT NULL,
    allowed_languages text[] DEFAULT '{CPP14,C11,PAS,PP,PY3,JAVA}'::text[] NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    uid character varying(64) DEFAULT encode(public.gen_random_bytes(32), 'hex'::text) NOT NULL,
    problem_group_id integer,
    CONSTRAINT chk_problems_difficulty_rating CHECK (((difficulty_rating IS NULL) OR ((difficulty_rating >= 1) AND (difficulty_rating <= 4000)))),
    CONSTRAINT problems_sub_source_vis_check CHECK (((submission_source_visibility)::text = ANY ((ARRAY['global'::character varying, 'always'::character varying, 'after_ac'::character varying, 'hidden'::character varying])::text[]))),
    CONSTRAINT problems_tc_res_vis_check CHECK (((testcase_result_visibility)::text = ANY ((ARRAY['all'::character varying, 'summary'::character varying, 'hidden'::character varying])::text[]))),
    CONSTRAINT problems_tc_vis_check CHECK (((testcase_visibility)::text = ANY ((ARRAY['summary_only'::character varying, 'subtask_only'::character varying, 'case_verdict_only'::character varying, 'full_detail'::character varying, 'authors'::character varying, 'everyone'::character varying, 'hidden'::character varying])::text[]))),
    CONSTRAINT problems_uid_format CHECK (((uid)::text ~ '^[0-9a-f]{64}$'::text))
);

--
-- Name: problems_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.problems_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: problems_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.problems_id_seq OWNED BY public.problems.id;

--
-- Name: profiles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.profiles (
    id integer NOT NULL,
    user_id integer NOT NULL,
    display_rank character varying(50) DEFAULT 'user'::character varying NOT NULL,
    points double precision DEFAULT 0.0 NOT NULL,
    performance_points double precision DEFAULT 0.0 NOT NULL,
    rating integer DEFAULT 0 NOT NULL,
    about text DEFAULT ''::text NOT NULL,
    timezone character varying(64) DEFAULT 'Asia/Ho_Chi_Minh'::character varying NOT NULL,
    language character varying(10) DEFAULT 'vi'::character varying NOT NULL,
    site_theme character varying(20) DEFAULT 'system'::character varying NOT NULL,
    ace_theme character varying(64) DEFAULT 'github-light'::character varying NOT NULL,
    math_engine character varying(20) DEFAULT 'katex'::character varying NOT NULL,
    default_language character varying(32) DEFAULT 'CPP14'::character varying NOT NULL,
    custom_script text DEFAULT ''::text NOT NULL,
    custom_script_enabled boolean DEFAULT false NOT NULL,
    current_organization_id bigint,
    avatar_id character(64),
    avatar_url text DEFAULT ''::text NOT NULL,
    background_url text DEFAULT ''::text NOT NULL,
    background_opacity smallint DEFAULT 78 NOT NULL,
    background_blur smallint DEFAULT 6 NOT NULL,
    display_name_override character varying(150) DEFAULT ''::character varying NOT NULL,
    badges text[] DEFAULT '{}'::text[] NOT NULL,
    display_badge character varying(64) DEFAULT ''::character varying NOT NULL,
    last_access_time timestamp with time zone,
    last_ip character varying(64) DEFAULT ''::character varying NOT NULL,
    comment_mute boolean DEFAULT false NOT NULL,
    is_unlisted boolean DEFAULT false NOT NULL,
    allow_tagging boolean DEFAULT true NOT NULL,
    internal_notes text DEFAULT ''::text NOT NULL,
    ban_reason text DEFAULT ''::text NOT NULL,
    ip_allowlist text DEFAULT ''::text NOT NULL,
    current_contest_id bigint,
    school character varying(160) DEFAULT ''::character varying NOT NULL,
    website_url character varying(512) DEFAULT ''::character varying NOT NULL,
    CONSTRAINT chk_profiles_background_blur CHECK (((background_blur >= 0) AND (background_blur <= 24))),
    CONSTRAINT chk_profiles_background_opacity CHECK (((background_opacity >= 20) AND (background_opacity <= 95))),
    CONSTRAINT chk_profiles_math_engine CHECK (((math_engine)::text = ANY (ARRAY['katex'::text, 'mathjax'::text, 'mathoid'::text, 'svg'::text]))),
    CONSTRAINT profiles_background_blur_check CHECK (((background_blur >= 0) AND (background_blur <= 24))),
    CONSTRAINT profiles_background_opacity_check CHECK (((background_opacity >= 20) AND (background_opacity <= 95)))
);

--
-- Name: profiles_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.profiles_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: profiles_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.profiles_id_seq OWNED BY public.profiles.id;

--
-- Name: pvp_match_participants; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.pvp_match_participants (
    match_id uuid NOT NULL,
    user_id bigint NOT NULL,
    slot smallint NOT NULL,
    effective_rating integer DEFAULT 0 NOT NULL,
    best_score double precision DEFAULT 0 NOT NULL,
    best_score_at timestamp with time zone,
    ac_at timestamp with time zone,
    submission_count integer DEFAULT 0 NOT NULL,
    wrong_subs_before_best integer DEFAULT 0 NOT NULL,
    penalty_secs integer DEFAULT 0 NOT NULL,
    is_connected boolean DEFAULT true NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    disconnected_at timestamp with time zone,
    forfeit_deadline timestamp with time zone,
    surrendered boolean DEFAULT false NOT NULL,
    points_delta integer DEFAULT 0 NOT NULL
);

--
-- Name: pvp_matches; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.pvp_matches (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    mode character varying(24) DEFAULT '1v1'::character varying NOT NULL,
    status character varying(24) DEFAULT 'active'::character varying NOT NULL,
    problem_id bigint NOT NULL,
    target_rating integer,
    stake_points integer NOT NULL,
    draw_penalty_points integer NOT NULL,
    wrong_sub_penalty_secs integer DEFAULT 300 NOT NULL,
    duration_secs integer DEFAULT 3600 NOT NULL,
    disconnect_grace_secs integer DEFAULT 300 NOT NULL,
    started_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    finished_at timestamp with time zone,
    winner_user_id bigint,
    finish_reason character varying(32),
    settlement_json jsonb DEFAULT '{}'::jsonb NOT NULL,
    CONSTRAINT chk_pvp_matches_finish_reason CHECK (((finish_reason IS NULL) OR ((finish_reason)::text = ANY ((ARRAY['ac'::character varying, 'timeout_tiebreak'::character varying, 'draw_timeout'::character varying, 'forfeit_disconnect'::character varying, 'draw_both_disconnect'::character varying, 'surrender'::character varying, 'admin_cancelled'::character varying])::text[])))),
    CONSTRAINT chk_pvp_matches_status CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'finished'::character varying, 'cancelled'::character varying])::text[])))
);

--
-- Name: pvp_point_ledger; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.pvp_point_ledger (
    id bigint NOT NULL,
    user_id bigint NOT NULL,
    delta integer NOT NULL,
    balance_after integer NOT NULL,
    reason character varying(40) NOT NULL,
    match_id uuid,
    metadata_json jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT pvp_point_ledger_balance_after_check CHECK ((balance_after >= 0))
);

--
-- Name: pvp_point_ledger_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.pvp_point_ledger_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: pvp_point_ledger_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.pvp_point_ledger_id_seq OWNED BY public.pvp_point_ledger.id;

--
-- Name: pvp_queue_entries; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.pvp_queue_entries (
    user_id bigint NOT NULL,
    mode character varying(24) DEFAULT '1v1'::character varying NOT NULL,
    effective_rating integer DEFAULT 0 NOT NULL,
    priority_boost integer DEFAULT 0 NOT NULL,
    queued_at timestamp with time zone DEFAULT now() NOT NULL,
    last_heartbeat_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: pvp_ready_checks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.pvp_ready_checks (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    mode character varying(24) DEFAULT '1v1'::character varying NOT NULL,
    status character varying(24) DEFAULT 'pending'::character varying NOT NULL,
    user1_id bigint NOT NULL,
    user2_id bigint NOT NULL,
    user1_rating integer DEFAULT 0 NOT NULL,
    user2_rating integer DEFAULT 0 NOT NULL,
    user1_queued_at timestamp with time zone NOT NULL,
    user2_queued_at timestamp with time zone NOT NULL,
    user1_status character varying(16) DEFAULT 'pending'::character varying NOT NULL,
    user2_status character varying(16) DEFAULT 'pending'::character varying NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    match_id uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    resolved_at timestamp with time zone,
    CONSTRAINT chk_pvp_ready_checks_status CHECK (((status)::text = ANY ((ARRAY['pending'::character varying, 'accepted'::character varying, 'cancelled'::character varying])::text[]))),
    CONSTRAINT chk_pvp_ready_checks_u1 CHECK (((user1_status)::text = ANY ((ARRAY['pending'::character varying, 'ready'::character varying, 'declined'::character varying, 'timeout'::character varying])::text[]))),
    CONSTRAINT chk_pvp_ready_checks_u2 CHECK (((user2_status)::text = ANY ((ARRAY['pending'::character varying, 'ready'::character varying, 'declined'::character varying, 'timeout'::character varying])::text[])))
);

--
-- Name: released_shortnames; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.released_shortnames (
    kind text NOT NULL,
    previous text NOT NULL
);

--
-- Name: short_urls; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.short_urls (
    id integer NOT NULL,
    code character varying(32) NOT NULL,
    target_url text NOT NULL,
    clicks integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: short_urls_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.short_urls_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: short_urls_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.short_urls_id_seq OWNED BY public.short_urls.id;

--
-- Name: submission_testcases; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.submission_testcases (
    id integer NOT NULL,
    submission_id integer NOT NULL,
    testcase_id integer,
    verdict character varying(10) NOT NULL,
    points double precision DEFAULT 0.0 NOT NULL,
    time_taken double precision DEFAULT 0.0 NOT NULL,
    memory_taken integer DEFAULT 0 NOT NULL,
    is_pretest boolean DEFAULT false NOT NULL,
    stdout text,
    stderr text,
    case_number integer DEFAULT 0 NOT NULL,
    batch_id integer DEFAULT 0 NOT NULL,
    max_points double precision DEFAULT 0.0 NOT NULL,
    checker_feedback text DEFAULT ''::text NOT NULL,
    input_preview text DEFAULT ''::text NOT NULL,
    expected_preview text DEFAULT ''::text NOT NULL,
    output_preview text DEFAULT ''::text NOT NULL
);

--
-- Name: submission_testcases_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.submission_testcases_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: submission_testcases_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.submission_testcases_id_seq OWNED BY public.submission_testcases.id;

--
-- Name: submissions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.submissions (
    id integer NOT NULL,
    public_id character varying(64) DEFAULT encode(sha256((((('tyyoj-sub:'::text || (gen_random_uuid())::text) || ':'::text) || (clock_timestamp())::text))::bytea), 'hex'::text) NOT NULL,
    user_id integer NOT NULL,
    problem_id integer NOT NULL,
    contest_id integer,
    pvp_match_id uuid,
    language character varying(50) NOT NULL,
    source_code text NOT NULL,
    verdict character varying(10) DEFAULT 'QU'::character varying NOT NULL,
    points double precision DEFAULT 0.0 NOT NULL,
    time_taken double precision DEFAULT 0.0 NOT NULL,
    memory_taken integer DEFAULT 0 NOT NULL,
    grading_phase character varying(16) DEFAULT 'full'::character varying NOT NULL,
    pretest_passed boolean,
    include_pretest_points boolean DEFAULT true NOT NULL,
    is_virtual boolean DEFAULT false NOT NULL,
    submitted_at timestamp with time zone DEFAULT now() NOT NULL,
    total_cases integer DEFAULT 0 NOT NULL,
    passed_cases integer DEFAULT 0 NOT NULL,
    max_points double precision DEFAULT 100.0 NOT NULL,
    compile_error text DEFAULT ''::text NOT NULL,
    case_points double precision DEFAULT 0.0 NOT NULL,
    case_total double precision DEFAULT 0.0 NOT NULL,
    judge_name character varying(100) DEFAULT ''::character varying NOT NULL,
    rejudged_at timestamp with time zone,
    CONSTRAINT chk_submissions_grading_phase CHECK (((grading_phase)::text = ANY ((ARRAY['pretest'::character varying, 'full'::character varying])::text[])))
);

--
-- Name: submissions_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.submissions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: submissions_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.submissions_id_seq OWNED BY public.submissions.id;

--
-- Name: system_error_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.system_error_logs (
    id bigint NOT NULL,
    error_id character varying(32) NOT NULL,
    severity character varying(16) DEFAULT 'error'::character varying NOT NULL,
    subsystem character varying(64) NOT NULL,
    http_method character varying(16) DEFAULT ''::character varying NOT NULL,
    request_path text DEFAULT ''::text NOT NULL,
    status_code smallint DEFAULT 500 NOT NULL,
    user_id bigint,
    username character varying(150) DEFAULT ''::character varying NOT NULL,
    client_ip character varying(64) DEFAULT ''::character varying NOT NULL,
    user_message text NOT NULL,
    admin_detail text NOT NULL,
    diagnostics_json jsonb DEFAULT '{}'::jsonb NOT NULL,
    is_resolved boolean DEFAULT false NOT NULL,
    resolved_by bigint,
    resolved_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT chk_system_error_logs_severity CHECK (((severity)::text = ANY ((ARRAY['warning'::character varying, 'error'::character varying, 'critical'::character varying])::text[])))
);

--
-- Name: system_error_logs_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.system_error_logs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: system_error_logs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.system_error_logs_id_seq OWNED BY public.system_error_logs.id;

--
-- Name: testcases; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.testcases (
    id integer NOT NULL,
    problem_id integer NOT NULL,
    order_num integer NOT NULL,
    input_data text NOT NULL,
    output_data text NOT NULL,
    points integer DEFAULT 10 NOT NULL,
    is_pretest boolean DEFAULT false NOT NULL
);

--
-- Name: testcases_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.testcases_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: testcases_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.testcases_id_seq OWNED BY public.testcases.id;

--
-- Name: ticket_messages; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ticket_messages (
    id integer NOT NULL,
    ticket_id integer NOT NULL,
    user_id integer NOT NULL,
    message text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: ticket_messages_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.ticket_messages_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: ticket_messages_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.ticket_messages_id_seq OWNED BY public.ticket_messages.id;

--
-- Name: tickets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tickets (
    id integer NOT NULL,
    user_id integer NOT NULL,
    title character varying(255) NOT NULL,
    status character varying(20) DEFAULT 'open'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: tickets_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.tickets_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: tickets_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.tickets_id_seq OWNED BY public.tickets.id;

--
-- Name: upload_sessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.upload_sessions (
    id uuid NOT NULL,
    uploader_id bigint NOT NULL,
    purpose character varying(32) NOT NULL,
    target_code character varying(64),
    filename text NOT NULL,
    content_type character varying(255) DEFAULT 'application/octet-stream'::character varying NOT NULL,
    total_size bigint NOT NULL,
    chunk_size integer NOT NULL,
    total_chunks integer NOT NULL,
    received_chunks integer[] DEFAULT '{}'::integer[] NOT NULL,
    expected_sha256 character(64),
    archive_format character varying(32) DEFAULT 'auto'::character varying NOT NULL,
    auto_populate boolean DEFAULT true NOT NULL,
    status character varying(16) DEFAULT 'uploading'::character varying NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    target_uid character varying(64),
    CONSTRAINT upload_sessions_chunk_size_check CHECK (((chunk_size >= 1048576) AND (chunk_size <= 10485760))),
    CONSTRAINT upload_sessions_purpose_check CHECK (((purpose)::text = ANY ((ARRAY['media'::character varying, 'problem_data'::character varying])::text[]))),
    CONSTRAINT upload_sessions_status_check CHECK (((status)::text = ANY ((ARRAY['uploading'::character varying, 'completed'::character varying, 'canceled'::character varying, 'expired'::character varying])::text[]))),
    CONSTRAINT upload_sessions_total_chunks_check CHECK ((total_chunks >= 1)),
    CONSTRAINT upload_sessions_total_size_check CHECK ((total_size >= 0))
);

--
-- Name: url_revision; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.url_revision (
    singleton boolean NOT NULL,
    revision bigint NOT NULL,
    CONSTRAINT url_revision_singleton_check CHECK (singleton)
);

--
-- Name: user_2fa; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_2fa (
    id integer NOT NULL,
    user_id integer NOT NULL,
    totp_secret character varying(64),
    enabled boolean DEFAULT false NOT NULL,
    backup_codes text,
    last_totp_step bigint
);

--
-- Name: user_2fa_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.user_2fa_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: user_2fa_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.user_2fa_id_seq OWNED BY public.user_2fa.id;

--
-- Name: user_avatars; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_avatars (
    id character(64) NOT NULL,
    user_id integer NOT NULL,
    width integer NOT NULL,
    height integer NOT NULL,
    file_size bigint NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT user_avatars_file_size_check CHECK ((file_size >= 0)),
    CONSTRAINT user_avatars_height_check CHECK (((height > 0) AND (height <= 512))),
    CONSTRAINT user_avatars_id_hex_check CHECK ((id ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT user_avatars_width_check CHECK (((width > 0) AND (width <= 512)))
);

--
-- Name: user_daily_checkins; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_daily_checkins (
    id bigint NOT NULL,
    user_id bigint NOT NULL,
    checkin_date date NOT NULL,
    streak_day integer NOT NULL,
    cycle_day integer NOT NULL,
    points_awarded integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT user_daily_checkins_cycle_day_check CHECK (((cycle_day >= 1) AND (cycle_day <= 7)))
);

--
-- Name: user_daily_checkins_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.user_daily_checkins_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: user_daily_checkins_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.user_daily_checkins_id_seq OWNED BY public.user_daily_checkins.id;

--
-- Name: user_groups; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_groups (
    user_id integer NOT NULL,
    group_id integer NOT NULL
);

--
-- Name: user_permissions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_permissions (
    user_id integer NOT NULL,
    permission_id integer NOT NULL
);

--
-- Name: user_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_tokens (
    id integer NOT NULL,
    user_id integer NOT NULL,
    token character varying(64) NOT NULL,
    name character varying(100) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: user_tokens_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.user_tokens_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: user_tokens_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.user_tokens_id_seq OWNED BY public.user_tokens.id;

--
-- Name: user_webauthn_credentials; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_webauthn_credentials (
    id bigint NOT NULL,
    user_id integer NOT NULL,
    credential_id character varying(255) NOT NULL,
    label character varying(100) NOT NULL,
    public_key text DEFAULT ''::text NOT NULL,
    sign_count bigint DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: user_webauthn_credentials_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.user_webauthn_credentials_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: user_webauthn_credentials_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.user_webauthn_credentials_id_seq OWNED BY public.user_webauthn_credentials.id;

--
-- Name: users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.users (
    id integer NOT NULL,
    username character varying(150) NOT NULL,
    email character varying(254) NOT NULL,
    password_hash character varying(255) NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    is_staff boolean DEFAULT false NOT NULL,
    is_superuser boolean DEFAULT false NOT NULL,
    is_banned boolean DEFAULT false NOT NULL,
    is_muted boolean DEFAULT false NOT NULL,
    admin_tier character varying(32) DEFAULT 'none'::character varying NOT NULL,
    media_quota_bytes bigint,
    pvp_points integer DEFAULT 0 NOT NULL,
    pvp_wins integer DEFAULT 0 NOT NULL,
    pvp_losses integer DEFAULT 0 NOT NULL,
    pvp_draws integer DEFAULT 0 NOT NULL,
    checkin_streak integer DEFAULT 0 NOT NULL,
    checkin_best_streak integer DEFAULT 0 NOT NULL,
    last_checkin_date date,
    pvp_ready_miss_count integer DEFAULT 0 NOT NULL,
    pvp_ready_miss_date date,
    pvp_queue_ban_until timestamp with time zone,
    is_verified boolean DEFAULT false NOT NULL,
    verified_at timestamp with time zone,
    verified_by_user_id integer,
    verified_method character varying(24) DEFAULT ''::character varying NOT NULL,
    storage_quota_bytes bigint,
    chat_allow_dm character varying(16) DEFAULT 'everyone'::character varying NOT NULL,
    chat_muted_until timestamp with time zone,
    chat_mute_reason text DEFAULT ''::text NOT NULL,
    date_joined timestamp with time zone DEFAULT now() NOT NULL,
    userid character(64) DEFAULT encode(public.gen_random_bytes(32), 'hex'::text) NOT NULL,
    first_name character varying(150) DEFAULT ''::character varying NOT NULL,
    last_name character varying(150) DEFAULT ''::character varying NOT NULL,
    last_login timestamp with time zone,
    CONSTRAINT chk_users_pvp_points_non_negative CHECK ((pvp_points >= 0)),
    CONSTRAINT users_admin_tier_check CHECK (((admin_tier)::text = ANY ((ARRAY['owner'::character varying, 'super_admin'::character varying, 'content_admin'::character varying, 'curator'::character varying, 'none'::character varying])::text[]))),
    CONSTRAINT users_pvp_points_check CHECK ((pvp_points >= 0)),
    CONSTRAINT users_userid_format CHECK ((userid ~ '^[0-9a-f]{64}$'::text))
);

--
-- Name: users_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.users_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: users_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.users_id_seq OWNED BY public.users.id;

--
-- Name: admin_audit_logs id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_audit_logs ALTER COLUMN id SET DEFAULT nextval('public.admin_audit_logs_id_seq'::regclass);

--
-- Name: audit_logs id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_logs ALTER COLUMN id SET DEFAULT nextval('public.audit_logs_id_seq'::regclass);

--
-- Name: auth_groups id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.auth_groups ALTER COLUMN id SET DEFAULT nextval('public.auth_groups_id_seq'::regclass);

--
-- Name: blog_tags id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blog_tags ALTER COLUMN id SET DEFAULT nextval('public.blog_tags_id_seq'::regclass);

--
-- Name: blogs id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blogs ALTER COLUMN id SET DEFAULT nextval('public.blogs_id_seq'::regclass);

--
-- Name: chat_messages id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_messages ALTER COLUMN id SET DEFAULT nextval('public.chat_messages_id_seq'::regclass);

--
-- Name: chat_mutes id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_mutes ALTER COLUMN id SET DEFAULT nextval('public.chat_mutes_id_seq'::regclass);

--
-- Name: comments id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.comments ALTER COLUMN id SET DEFAULT nextval('public.comments_id_seq'::regclass);

--
-- Name: contest_announcements id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_announcements ALTER COLUMN id SET DEFAULT nextval('public.contest_announcements_id_seq'::regclass);

--
-- Name: contest_anticheat_bans id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_bans ALTER COLUMN id SET DEFAULT nextval('public.contest_anticheat_bans_id_seq'::regclass);

--
-- Name: contest_anticheat_flags id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_flags ALTER COLUMN id SET DEFAULT nextval('public.contest_anticheat_flags_id_seq'::regclass);

--
-- Name: contest_clarifications id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_clarifications ALTER COLUMN id SET DEFAULT nextval('public.contest_clarifications_id_seq'::regclass);

--
-- Name: contest_membership_events id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_membership_events ALTER COLUMN id SET DEFAULT nextval('public.contest_membership_events_id_seq'::regclass);

--
-- Name: contest_registrations id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_registrations ALTER COLUMN id SET DEFAULT nextval('public.contest_registrations_id_seq'::regclass);

--
-- Name: contests id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contests ALTER COLUMN id SET DEFAULT nextval('public.contests_id_seq'::regclass);

--
-- Name: ide_cloud_files id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ide_cloud_files ALTER COLUMN id SET DEFAULT nextval('public.ide_cloud_files_id_seq'::regclass);

--
-- Name: judge_blogposttranslation id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_blogposttranslation ALTER COLUMN id SET DEFAULT nextval('public.judge_blogposttranslation_id_seq'::regclass);

--
-- Name: judge_contesttranslation id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_contesttranslation ALTER COLUMN id SET DEFAULT nextval('public.judge_contesttranslation_id_seq'::regclass);

--
-- Name: judge_judge id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_judge ALTER COLUMN id SET DEFAULT nextval('public.judge_judge_id_seq'::regclass);

--
-- Name: judge_organizationtranslation id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_organizationtranslation ALTER COLUMN id SET DEFAULT nextval('public.judge_organizationtranslation_id_seq'::regclass);

--
-- Name: judge_problemtranslation id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_problemtranslation ALTER COLUMN id SET DEFAULT nextval('public.judge_problemtranslation_id_seq'::regclass);

--
-- Name: languages id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.languages ALTER COLUMN id SET DEFAULT nextval('public.languages_id_seq'::regclass);

--
-- Name: navbar id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.navbar ALTER COLUMN id SET DEFAULT nextval('public.navbar_id_seq'::regclass);

--
-- Name: organization_join_requests id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_join_requests ALTER COLUMN id SET DEFAULT nextval('public.organization_join_requests_id_seq'::regclass);

--
-- Name: organization_members id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_members ALTER COLUMN id SET DEFAULT nextval('public.organization_members_id_seq'::regclass);

--
-- Name: organization_problem_tags id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_problem_tags ALTER COLUMN id SET DEFAULT nextval('public.organization_problem_tags_id_seq'::regclass);

--
-- Name: organization_quota_grants id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_quota_grants ALTER COLUMN id SET DEFAULT nextval('public.organization_quota_grants_id_seq'::regclass);

--
-- Name: organizations id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organizations ALTER COLUMN id SET DEFAULT nextval('public.organizations_id_seq'::regclass);

--
-- Name: permissions id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.permissions ALTER COLUMN id SET DEFAULT nextval('public.permissions_id_seq'::regclass);

--
-- Name: problem_groups id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_groups ALTER COLUMN id SET DEFAULT nextval('public.problem_groups_id_seq'::regclass);

--
-- Name: problem_testcases id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_testcases ALTER COLUMN id SET DEFAULT nextval('public.problem_testcases_id_seq'::regclass);

--
-- Name: problems id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problems ALTER COLUMN id SET DEFAULT nextval('public.problems_id_seq'::regclass);

--
-- Name: profiles id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.profiles ALTER COLUMN id SET DEFAULT nextval('public.profiles_id_seq'::regclass);

--
-- Name: pvp_point_ledger id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_point_ledger ALTER COLUMN id SET DEFAULT nextval('public.pvp_point_ledger_id_seq'::regclass);

--
-- Name: short_urls id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.short_urls ALTER COLUMN id SET DEFAULT nextval('public.short_urls_id_seq'::regclass);

--
-- Name: submission_testcases id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.submission_testcases ALTER COLUMN id SET DEFAULT nextval('public.submission_testcases_id_seq'::regclass);

--
-- Name: submissions id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.submissions ALTER COLUMN id SET DEFAULT nextval('public.submissions_id_seq'::regclass);

--
-- Name: system_error_logs id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.system_error_logs ALTER COLUMN id SET DEFAULT nextval('public.system_error_logs_id_seq'::regclass);

--
-- Name: testcases id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.testcases ALTER COLUMN id SET DEFAULT nextval('public.testcases_id_seq'::regclass);

--
-- Name: ticket_messages id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ticket_messages ALTER COLUMN id SET DEFAULT nextval('public.ticket_messages_id_seq'::regclass);

--
-- Name: tickets id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tickets ALTER COLUMN id SET DEFAULT nextval('public.tickets_id_seq'::regclass);

--
-- Name: user_2fa id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_2fa ALTER COLUMN id SET DEFAULT nextval('public.user_2fa_id_seq'::regclass);

--
-- Name: user_daily_checkins id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_daily_checkins ALTER COLUMN id SET DEFAULT nextval('public.user_daily_checkins_id_seq'::regclass);

--
-- Name: user_tokens id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_tokens ALTER COLUMN id SET DEFAULT nextval('public.user_tokens_id_seq'::regclass);

--
-- Name: user_webauthn_credentials id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_webauthn_credentials ALTER COLUMN id SET DEFAULT nextval('public.user_webauthn_credentials_id_seq'::regclass);

--
-- Name: users id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users ALTER COLUMN id SET DEFAULT nextval('public.users_id_seq'::regclass);

--
-- Name: admin_audit_logs admin_audit_logs_audit_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_audit_logs
    ADD CONSTRAINT admin_audit_logs_audit_id_key UNIQUE (audit_id);

--
-- Name: admin_audit_logs admin_audit_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_audit_logs
    ADD CONSTRAINT admin_audit_logs_pkey PRIMARY KEY (id);

--
-- Name: audit_logs audit_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_logs
    ADD CONSTRAINT audit_logs_pkey PRIMARY KEY (id);

--
-- Name: auth_groups auth_groups_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.auth_groups
    ADD CONSTRAINT auth_groups_name_key UNIQUE (name);

--
-- Name: auth_groups auth_groups_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.auth_groups
    ADD CONSTRAINT auth_groups_pkey PRIMARY KEY (id);

--
-- Name: blog_post_authors blog_post_authors_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blog_post_authors
    ADD CONSTRAINT blog_post_authors_pkey PRIMARY KEY (blog_id, user_id);

--
-- Name: blog_post_tags blog_post_tags_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blog_post_tags
    ADD CONSTRAINT blog_post_tags_pkey PRIMARY KEY (blog_id, tag_id);

--
-- Name: blog_tags blog_tags_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blog_tags
    ADD CONSTRAINT blog_tags_pkey PRIMARY KEY (id);

--
-- Name: blog_tags blog_tags_slug_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blog_tags
    ADD CONSTRAINT blog_tags_slug_key UNIQUE (slug);

--
-- Name: blogs blogs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blogs
    ADD CONSTRAINT blogs_pkey PRIMARY KEY (id);

--
-- Name: blogs blogs_slug_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blogs
    ADD CONSTRAINT blogs_slug_key UNIQUE (slug);

--
-- Name: chat_channel_members chat_channel_members_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_channel_members
    ADD CONSTRAINT chat_channel_members_pkey PRIMARY KEY (channel_id, user_id);

--
-- Name: chat_channels chat_channels_channel_key_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_channels
    ADD CONSTRAINT chat_channels_channel_key_key UNIQUE (channel_key);

--
-- Name: chat_channels chat_channels_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_channels
    ADD CONSTRAINT chat_channels_pkey PRIMARY KEY (id);

--
-- Name: chat_message_reactions chat_message_reactions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_message_reactions
    ADD CONSTRAINT chat_message_reactions_pkey PRIMARY KEY (message_id, user_id, emoji);

--
-- Name: chat_messages chat_messages_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_messages
    ADD CONSTRAINT chat_messages_pkey PRIMARY KEY (id);

--
-- Name: chat_mutes chat_mutes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_mutes
    ADD CONSTRAINT chat_mutes_pkey PRIMARY KEY (id);

--
-- Name: chat_user_blocks chat_user_blocks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_user_blocks
    ADD CONSTRAINT chat_user_blocks_pkey PRIMARY KEY (blocker_user_id, blocked_user_id);

--
-- Name: cloudflared_config cloudflared_config_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cloudflared_config
    ADD CONSTRAINT cloudflared_config_pkey PRIMARY KEY (id);

--
-- Name: comments comments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.comments
    ADD CONSTRAINT comments_pkey PRIMARY KEY (id);

--
-- Name: contest_announcements contest_announcements_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_announcements
    ADD CONSTRAINT contest_announcements_pkey PRIMARY KEY (id);

--
-- Name: contest_anticheat_bans contest_anticheat_bans_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_bans
    ADD CONSTRAINT contest_anticheat_bans_pkey PRIMARY KEY (id);

--
-- Name: contest_anticheat_flags contest_anticheat_flags_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_flags
    ADD CONSTRAINT contest_anticheat_flags_pkey PRIMARY KEY (id);

--
-- Name: contest_authors contest_authors_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_authors
    ADD CONSTRAINT contest_authors_pkey PRIMARY KEY (contest_id, user_id);

--
-- Name: contest_banned_judges contest_banned_judges_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_banned_judges
    ADD CONSTRAINT contest_banned_judges_pkey PRIMARY KEY (contest_id, judge_id);

--
-- Name: contest_banned_users contest_banned_users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_banned_users
    ADD CONSTRAINT contest_banned_users_pkey PRIMARY KEY (contest_id, user_id);

--
-- Name: contest_clarifications contest_clarifications_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_clarifications
    ADD CONSTRAINT contest_clarifications_pkey PRIMARY KEY (id);

--
-- Name: contest_curators contest_curators_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_curators
    ADD CONSTRAINT contest_curators_pkey PRIMARY KEY (contest_id, user_id);

--
-- Name: contest_excluded_ratings contest_excluded_ratings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_excluded_ratings
    ADD CONSTRAINT contest_excluded_ratings_pkey PRIMARY KEY (contest_id, user_id);

--
-- Name: contest_membership_events contest_membership_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_membership_events
    ADD CONSTRAINT contest_membership_events_pkey PRIMARY KEY (id);

--
-- Name: contest_private_users contest_private_users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_private_users
    ADD CONSTRAINT contest_private_users_pkey PRIMARY KEY (contest_id, user_id);

--
-- Name: contest_problems contest_problems_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_problems
    ADD CONSTRAINT contest_problems_pkey PRIMARY KEY (contest_id, problem_id);

--
-- Name: contest_registrations contest_registrations_contest_id_user_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_registrations
    ADD CONSTRAINT contest_registrations_contest_id_user_id_key UNIQUE (contest_id, user_id);

--
-- Name: contest_registrations contest_registrations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_registrations
    ADD CONSTRAINT contest_registrations_pkey PRIMARY KEY (id);

--
-- Name: contest_scoreboard_viewers contest_scoreboard_viewers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_scoreboard_viewers
    ADD CONSTRAINT contest_scoreboard_viewers_pkey PRIMARY KEY (contest_id, user_id);

--
-- Name: contest_testers contest_testers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_testers
    ADD CONSTRAINT contest_testers_pkey PRIMARY KEY (contest_id, user_id);

--
-- Name: contests contests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contests
    ADD CONSTRAINT contests_pkey PRIMARY KEY (id);

--
-- Name: group_permissions group_permissions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_permissions
    ADD CONSTRAINT group_permissions_pkey PRIMARY KEY (group_id, permission_id);

--
-- Name: ide_cloud_files ide_cloud_files_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ide_cloud_files
    ADD CONSTRAINT ide_cloud_files_pkey PRIMARY KEY (id);

--
-- Name: judge_blogposttranslation judge_blogposttranslation_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_blogposttranslation
    ADD CONSTRAINT judge_blogposttranslation_pkey PRIMARY KEY (id);

--
-- Name: judge_contesttranslation judge_contesttranslation_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_contesttranslation
    ADD CONSTRAINT judge_contesttranslation_pkey PRIMARY KEY (id);

--
-- Name: judge_judge judge_judge_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_judge
    ADD CONSTRAINT judge_judge_name_key UNIQUE (name);

--
-- Name: judge_judge judge_judge_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_judge
    ADD CONSTRAINT judge_judge_pkey PRIMARY KEY (id);

--
-- Name: judge_organizationtranslation judge_organizationtranslation_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_organizationtranslation
    ADD CONSTRAINT judge_organizationtranslation_pkey PRIMARY KEY (id);

--
-- Name: judge_problemtranslation judge_problemtranslation_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_problemtranslation
    ADD CONSTRAINT judge_problemtranslation_pkey PRIMARY KEY (id);

--
-- Name: languages languages_key_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.languages
    ADD CONSTRAINT languages_key_key UNIQUE (key);

--
-- Name: languages languages_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.languages
    ADD CONSTRAINT languages_pkey PRIMARY KEY (id);

--
-- Name: media_files media_files_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.media_files
    ADD CONSTRAINT media_files_pkey PRIMARY KEY (id);

--
-- Name: misc_config misc_config_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.misc_config
    ADD CONSTRAINT misc_config_pkey PRIMARY KEY (key);

--
-- Name: navbar navbar_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.navbar
    ADD CONSTRAINT navbar_pkey PRIMARY KEY (id);

--
-- Name: organization_admins organization_admins_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_admins
    ADD CONSTRAINT organization_admins_pkey PRIMARY KEY (organization_id, user_id);

--
-- Name: organization_join_requests organization_join_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_join_requests
    ADD CONSTRAINT organization_join_requests_pkey PRIMARY KEY (id);

--
-- Name: organization_members organization_members_organization_id_user_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_members
    ADD CONSTRAINT organization_members_organization_id_user_id_key UNIQUE (organization_id, user_id);

--
-- Name: organization_members organization_members_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_members
    ADD CONSTRAINT organization_members_pkey PRIMARY KEY (id);

--
-- Name: organization_problem_tags organization_problem_tags_organization_id_slug_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_problem_tags
    ADD CONSTRAINT organization_problem_tags_organization_id_slug_key UNIQUE (organization_id, slug);

--
-- Name: organization_problem_tags organization_problem_tags_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_problem_tags
    ADD CONSTRAINT organization_problem_tags_pkey PRIMARY KEY (id);

--
-- Name: organization_quota_grants organization_quota_grants_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_quota_grants
    ADD CONSTRAINT organization_quota_grants_pkey PRIMARY KEY (id);

--
-- Name: organizations organizations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organizations
    ADD CONSTRAINT organizations_pkey PRIMARY KEY (id);

--
-- Name: organizations organizations_slug_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organizations
    ADD CONSTRAINT organizations_slug_key UNIQUE (slug);

--
-- Name: permissions permissions_codename_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.permissions
    ADD CONSTRAINT permissions_codename_key UNIQUE (codename);

--
-- Name: permissions permissions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.permissions
    ADD CONSTRAINT permissions_pkey PRIMARY KEY (id);

--
-- Name: problem_authors problem_authors_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_authors
    ADD CONSTRAINT problem_authors_pkey PRIMARY KEY (problem_id, user_id);

--
-- Name: problem_banned_users problem_banned_users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_banned_users
    ADD CONSTRAINT problem_banned_users_pkey PRIMARY KEY (problem_id, user_id);

--
-- Name: problem_curators problem_curators_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_curators
    ADD CONSTRAINT problem_curators_pkey PRIMARY KEY (problem_id, user_id);

--
-- Name: problem_data problem_data_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_data
    ADD CONSTRAINT problem_data_pkey PRIMARY KEY (problem_id);

--
-- Name: problem_groups problem_groups_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_groups
    ADD CONSTRAINT problem_groups_name_key UNIQUE (name);

--
-- Name: problem_groups problem_groups_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_groups
    ADD CONSTRAINT problem_groups_pkey PRIMARY KEY (id);

--
-- Name: problem_identity problem_identity_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_identity
    ADD CONSTRAINT problem_identity_pkey PRIMARY KEY (uid);

--
-- Name: problem_identity problem_identity_problem_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_identity
    ADD CONSTRAINT problem_identity_problem_id_key UNIQUE (problem_id);

--
-- Name: problem_testcases problem_testcases_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_testcases
    ADD CONSTRAINT problem_testcases_pkey PRIMARY KEY (id);

--
-- Name: problem_testers problem_testers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_testers
    ADD CONSTRAINT problem_testers_pkey PRIMARY KEY (problem_id, user_id);

--
-- Name: problems problems_code_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problems
    ADD CONSTRAINT problems_code_key UNIQUE (code);

--
-- Name: problems problems_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problems
    ADD CONSTRAINT problems_pkey PRIMARY KEY (id);

--
-- Name: profiles profiles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.profiles
    ADD CONSTRAINT profiles_pkey PRIMARY KEY (id);

--
-- Name: profiles profiles_user_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.profiles
    ADD CONSTRAINT profiles_user_id_key UNIQUE (user_id);

--
-- Name: pvp_match_participants pvp_match_participants_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_match_participants
    ADD CONSTRAINT pvp_match_participants_pkey PRIMARY KEY (match_id, user_id);

--
-- Name: pvp_matches pvp_matches_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_matches
    ADD CONSTRAINT pvp_matches_pkey PRIMARY KEY (id);

--
-- Name: pvp_point_ledger pvp_point_ledger_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_point_ledger
    ADD CONSTRAINT pvp_point_ledger_pkey PRIMARY KEY (id);

--
-- Name: pvp_queue_entries pvp_queue_entries_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_queue_entries
    ADD CONSTRAINT pvp_queue_entries_pkey PRIMARY KEY (user_id);

--
-- Name: pvp_ready_checks pvp_ready_checks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_ready_checks
    ADD CONSTRAINT pvp_ready_checks_pkey PRIMARY KEY (id);

--
-- Name: released_shortnames released_shortnames_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.released_shortnames
    ADD CONSTRAINT released_shortnames_pkey PRIMARY KEY (kind, previous);

--
-- Name: short_urls short_urls_code_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.short_urls
    ADD CONSTRAINT short_urls_code_key UNIQUE (code);

--
-- Name: short_urls short_urls_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.short_urls
    ADD CONSTRAINT short_urls_pkey PRIMARY KEY (id);

--
-- Name: submission_testcases submission_testcases_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.submission_testcases
    ADD CONSTRAINT submission_testcases_pkey PRIMARY KEY (id);

--
-- Name: submissions submissions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.submissions
    ADD CONSTRAINT submissions_pkey PRIMARY KEY (id);

--
-- Name: system_error_logs system_error_logs_error_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.system_error_logs
    ADD CONSTRAINT system_error_logs_error_id_key UNIQUE (error_id);

--
-- Name: system_error_logs system_error_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.system_error_logs
    ADD CONSTRAINT system_error_logs_pkey PRIMARY KEY (id);

--
-- Name: testcases testcases_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.testcases
    ADD CONSTRAINT testcases_pkey PRIMARY KEY (id);

--
-- Name: ticket_messages ticket_messages_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ticket_messages
    ADD CONSTRAINT ticket_messages_pkey PRIMARY KEY (id);

--
-- Name: tickets tickets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tickets
    ADD CONSTRAINT tickets_pkey PRIMARY KEY (id);

--
-- Name: upload_sessions upload_sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.upload_sessions
    ADD CONSTRAINT upload_sessions_pkey PRIMARY KEY (id);

--
-- Name: judge_blogposttranslation uq_blogpost_lang; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_blogposttranslation
    ADD CONSTRAINT uq_blogpost_lang UNIQUE (blogpost_id, lang);

--
-- Name: judge_contesttranslation uq_contest_lang; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_contesttranslation
    ADD CONSTRAINT uq_contest_lang UNIQUE (contest_id, lang);

--
-- Name: judge_organizationtranslation uq_organization_lang; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_organizationtranslation
    ADD CONSTRAINT uq_organization_lang UNIQUE (organization_id, lang);

--
-- Name: judge_problemtranslation uq_problem_lang; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_problemtranslation
    ADD CONSTRAINT uq_problem_lang UNIQUE (problem_id, lang);

--
-- Name: url_revision url_revision_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.url_revision
    ADD CONSTRAINT url_revision_pkey PRIMARY KEY (singleton);

--
-- Name: user_2fa user_2fa_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_2fa
    ADD CONSTRAINT user_2fa_pkey PRIMARY KEY (id);

--
-- Name: user_2fa user_2fa_user_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_2fa
    ADD CONSTRAINT user_2fa_user_id_key UNIQUE (user_id);

--
-- Name: user_avatars user_avatars_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_avatars
    ADD CONSTRAINT user_avatars_pkey PRIMARY KEY (id);

--
-- Name: user_daily_checkins user_daily_checkins_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_daily_checkins
    ADD CONSTRAINT user_daily_checkins_pkey PRIMARY KEY (id);

--
-- Name: user_daily_checkins user_daily_checkins_user_id_checkin_date_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_daily_checkins
    ADD CONSTRAINT user_daily_checkins_user_id_checkin_date_key UNIQUE (user_id, checkin_date);

--
-- Name: user_groups user_groups_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_groups
    ADD CONSTRAINT user_groups_pkey PRIMARY KEY (user_id, group_id);

--
-- Name: user_permissions user_permissions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_permissions
    ADD CONSTRAINT user_permissions_pkey PRIMARY KEY (user_id, permission_id);

--
-- Name: user_tokens user_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_tokens
    ADD CONSTRAINT user_tokens_pkey PRIMARY KEY (id);

--
-- Name: user_tokens user_tokens_token_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_tokens
    ADD CONSTRAINT user_tokens_token_key UNIQUE (token);

--
-- Name: user_webauthn_credentials user_webauthn_credentials_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_webauthn_credentials
    ADD CONSTRAINT user_webauthn_credentials_pkey PRIMARY KEY (id);

--
-- Name: user_webauthn_credentials user_webauthn_credentials_user_id_credential_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_webauthn_credentials
    ADD CONSTRAINT user_webauthn_credentials_user_id_credential_id_key UNIQUE (user_id, credential_id);

--
-- Name: users users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);

--
-- Name: users users_username_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_username_key UNIQUE (username);

--
-- Name: active_contests_by_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX active_contests_by_user ON public.contest_registrations USING btree (user_id, contest_id) WHERE ((left_at IS NULL) AND (NOT is_disqualified));

--
-- Name: contests_contestid_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX contests_contestid_key ON public.contests USING btree (contestid);

--
-- Name: contests_key_active_uidx; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX contests_key_active_uidx ON public.contests USING btree (key) WHERE (deleted_at IS NULL);

--
-- Name: idx_admin_audit_logs_action; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_admin_audit_logs_action ON public.admin_audit_logs USING btree (action);

--
-- Name: idx_admin_audit_logs_actor; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_admin_audit_logs_actor ON public.admin_audit_logs USING btree (actor_user_id, created_at DESC);

--
-- Name: idx_admin_audit_logs_audit_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_admin_audit_logs_audit_id ON public.admin_audit_logs USING btree (audit_id);

--
-- Name: idx_admin_audit_logs_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_admin_audit_logs_created_at ON public.admin_audit_logs USING btree (created_at DESC);

--
-- Name: idx_admin_audit_logs_entity; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_admin_audit_logs_entity ON public.admin_audit_logs USING btree (entity_type, entity_id, created_at DESC);

--
-- Name: idx_blog_post_authors_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_blog_post_authors_user ON public.blog_post_authors USING btree (user_id);

--
-- Name: idx_blog_post_tags_tag; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_blog_post_tags_tag ON public.blog_post_tags USING btree (tag_id, blog_id);

--
-- Name: idx_blogs_feed_order; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_blogs_feed_order ON public.blogs USING btree (is_sticky DESC, is_pinned DESC, publish_after DESC, id DESC) WHERE (deleted_at IS NULL);

--
-- Name: idx_blogs_global_feed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_blogs_global_feed ON public.blogs USING btree (is_global, is_public, publish_after DESC) WHERE ((deleted_at IS NULL) AND (is_global = true));

--
-- Name: idx_blogs_org_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_blogs_org_id ON public.blogs USING btree (organization_id);

--
-- Name: idx_blogs_slug_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_blogs_slug_active ON public.blogs USING btree (slug) WHERE (deleted_at IS NULL);

--
-- Name: idx_chat_channel_members_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_chat_channel_members_user ON public.chat_channel_members USING btree (user_id, channel_id);

--
-- Name: idx_chat_channels_type_last_msg; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_chat_channels_type_last_msg ON public.chat_channels USING btree (channel_type, last_message_at DESC NULLS LAST);

--
-- Name: idx_chat_messages_channel_id_desc; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_chat_messages_channel_id_desc ON public.chat_messages USING btree (channel_id, id DESC);

--
-- Name: idx_chat_messages_clarification; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_chat_messages_clarification ON public.chat_messages USING btree (channel_id, clarification_owner_id, id DESC);

--
-- Name: idx_chat_messages_pinned; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_chat_messages_pinned ON public.chat_messages USING btree (channel_id, is_pinned) WHERE (is_pinned = true);

--
-- Name: idx_chat_mutes_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_chat_mutes_active ON public.chat_mutes USING btree (user_id, lifted_at, expires_at);

--
-- Name: idx_comments_blog_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_comments_blog_created ON public.comments USING btree (blog_id, created_at) WHERE ((blog_id IS NOT NULL) AND (deleted_at IS NULL));

--
-- Name: idx_comments_target_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_comments_target_created ON public.comments USING btree (target_type, target_id, created_at) WHERE (deleted_at IS NULL);

--
-- Name: idx_contest_announcements_cid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_contest_announcements_cid ON public.contest_announcements USING btree (contest_id, date DESC);

--
-- Name: idx_contest_anticheat_bans_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_contest_anticheat_bans_active ON public.contest_anticheat_bans USING btree (contest_id, user_id, is_active, banned_until DESC);

--
-- Name: idx_contest_anticheat_bans_contest_banned; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_contest_anticheat_bans_contest_banned ON public.contest_anticheat_bans USING btree (contest_id, banned_at DESC);

--
-- Name: idx_contest_anticheat_flags_contest_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_contest_anticheat_flags_contest_status ON public.contest_anticheat_flags USING btree (contest_id, status, created_at DESC);

--
-- Name: idx_contest_anticheat_flags_contest_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_contest_anticheat_flags_contest_user ON public.contest_anticheat_flags USING btree (contest_id, user_id, status);

--
-- Name: idx_contest_anticheat_flags_submission; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_contest_anticheat_flags_submission ON public.contest_anticheat_flags USING btree (submission_id, matched_submission_id);

--
-- Name: idx_contest_clarifications_cid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_contest_clarifications_cid ON public.contest_clarifications USING btree (contest_id, created_at DESC);

--
-- Name: idx_contests_active_start; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_contests_active_start ON public.contests USING btree (deleted_at, start_time DESC);

--
-- Name: idx_contests_auto_system_test; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_contests_auto_system_test ON public.contests USING btree (end_time, system_test_status) WHERE ((deleted_at IS NULL) AND (enable_pretests = true) AND (auto_system_test = true));

--
-- Name: idx_contests_org_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_contests_org_id ON public.contests USING btree (organization_id);

--
-- Name: idx_group_permissions_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_group_permissions_group ON public.group_permissions USING btree (group_id);

--
-- Name: idx_ide_cloud_files_user_folder; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_ide_cloud_files_user_folder ON public.ide_cloud_files USING btree (user_id, folder);

--
-- Name: idx_ide_cloud_files_user_pinned_updated; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_ide_cloud_files_user_pinned_updated ON public.ide_cloud_files USING btree (user_id, is_pinned DESC, updated_at DESC);

--
-- Name: idx_judge_judge_auto_start; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_judge_judge_auto_start ON public.judge_judge USING btree (auto_start) WHERE (auto_start = true);

--
-- Name: idx_media_files_context_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_media_files_context_created ON public.media_files USING btree (source_context, created_at DESC);

--
-- Name: idx_media_files_owner_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_media_files_owner_created ON public.media_files USING btree (owner_user_id, created_at DESC);

--
-- Name: idx_media_files_uploader_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_media_files_uploader_created ON public.media_files USING btree (uploader_id, created_at DESC);

--
-- Name: idx_org_join_requests_org_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_org_join_requests_org_status ON public.organization_join_requests USING btree (organization_id, status, created_at DESC);

--
-- Name: idx_org_quota_grants_org_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_org_quota_grants_org_id ON public.organization_quota_grants USING btree (organization_id, start_date);

--
-- Name: idx_problem_testcases_pid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_problem_testcases_pid ON public.problem_testcases USING btree (problem_id, order_index);

--
-- Name: idx_problems_difficulty_rating; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_problems_difficulty_rating ON public.problems USING btree (difficulty_rating);

--
-- Name: idx_problems_public_code; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_problems_public_code ON public.problems USING btree (is_public, is_organization_private, code);

--
-- Name: idx_profiles_points_desc; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_profiles_points_desc ON public.profiles USING btree (points DESC, user_id);

--
-- Name: idx_profiles_rating_desc; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_profiles_rating_desc ON public.profiles USING btree (rating DESC, user_id);

--
-- Name: idx_profiles_unlisted; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_profiles_unlisted ON public.profiles USING btree (is_unlisted);

--
-- Name: idx_pvp_match_participants_forfeit; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_pvp_match_participants_forfeit ON public.pvp_match_participants USING btree (forfeit_deadline) WHERE (forfeit_deadline IS NOT NULL);

--
-- Name: idx_pvp_match_participants_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_pvp_match_participants_user ON public.pvp_match_participants USING btree (user_id, match_id);

--
-- Name: idx_pvp_matches_finished_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_pvp_matches_finished_at ON public.pvp_matches USING btree (finished_at DESC) WHERE (finished_at IS NOT NULL);

--
-- Name: idx_pvp_matches_status_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_pvp_matches_status_expires ON public.pvp_matches USING btree (status, expires_at);

--
-- Name: idx_pvp_point_ledger_user_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_pvp_point_ledger_user_created ON public.pvp_point_ledger USING btree (user_id, created_at DESC);

--
-- Name: idx_pvp_queue_entries_mode_queued; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_pvp_queue_entries_mode_queued ON public.pvp_queue_entries USING btree (mode, priority_boost DESC, queued_at);

--
-- Name: idx_pvp_ready_checks_status_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_pvp_ready_checks_status_expires ON public.pvp_ready_checks USING btree (status, expires_at);

--
-- Name: idx_pvp_ready_checks_user1_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_pvp_ready_checks_user1_status ON public.pvp_ready_checks USING btree (user1_id, status);

--
-- Name: idx_pvp_ready_checks_user2_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_pvp_ready_checks_user2_status ON public.pvp_ready_checks USING btree (user2_id, status);

--
-- Name: idx_submission_testcases_sub_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_submission_testcases_sub_id ON public.submission_testcases USING btree (submission_id);

--
-- Name: idx_submissions_contest_submitted; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_submissions_contest_submitted ON public.submissions USING btree (contest_id, submitted_at) WHERE (contest_id IS NOT NULL);

--
-- Name: idx_submissions_contest_sys_test; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_submissions_contest_sys_test ON public.submissions USING btree (contest_id, is_virtual, grading_phase, pretest_passed) WHERE (contest_id IS NOT NULL);

--
-- Name: idx_submissions_problem_submitted; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_submissions_problem_submitted ON public.submissions USING btree (problem_id, submitted_at DESC);

--
-- Name: idx_submissions_public_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_submissions_public_id ON public.submissions USING btree (public_id);

--
-- Name: idx_submissions_public_id_prefix; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_submissions_public_id_prefix ON public.submissions USING btree (public_id text_pattern_ops);

--
-- Name: idx_submissions_pvp_match_user_submitted; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_submissions_pvp_match_user_submitted ON public.submissions USING btree (pvp_match_id, user_id, submitted_at) WHERE (pvp_match_id IS NOT NULL);

--
-- Name: idx_submissions_submitted_id_desc; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_submissions_submitted_id_desc ON public.submissions USING btree (submitted_at DESC, id DESC);

--
-- Name: idx_submissions_user_problem_verdict; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_submissions_user_problem_verdict ON public.submissions USING btree (user_id, problem_id, verdict);

--
-- Name: idx_submissions_user_submitted; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_submissions_user_submitted ON public.submissions USING btree (user_id, submitted_at DESC);

--
-- Name: idx_submissions_verdict_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_submissions_verdict_id ON public.submissions USING btree (verdict, id DESC);

--
-- Name: idx_system_error_logs_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_system_error_logs_created_at ON public.system_error_logs USING btree (created_at DESC);

--
-- Name: idx_system_error_logs_error_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_system_error_logs_error_id ON public.system_error_logs USING btree (error_id);

--
-- Name: idx_system_error_logs_subsystem_severity; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_system_error_logs_subsystem_severity ON public.system_error_logs USING btree (subsystem, severity);

--
-- Name: idx_system_error_logs_user_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_system_error_logs_user_created ON public.system_error_logs USING btree (user_id, created_at DESC);

--
-- Name: idx_testcases_problem_pretest; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_testcases_problem_pretest ON public.testcases USING btree (problem_id, is_pretest DESC, order_num, id);

--
-- Name: idx_upload_sessions_uploader_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_upload_sessions_uploader_status ON public.upload_sessions USING btree (uploader_id, status, expires_at);

--
-- Name: idx_user_avatars_user_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_avatars_user_created ON public.user_avatars USING btree (user_id, created_at DESC);

--
-- Name: idx_user_daily_checkins_user_date; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_daily_checkins_user_date ON public.user_daily_checkins USING btree (user_id, checkin_date DESC);

--
-- Name: idx_user_groups_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_groups_user ON public.user_groups USING btree (user_id);

--
-- Name: idx_users_admin_tier; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_users_admin_tier ON public.users USING btree (admin_tier);

--
-- Name: idx_users_pvp_leaderboard; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_users_pvp_leaderboard ON public.users USING btree (pvp_points DESC, pvp_wins DESC, id);

--
-- Name: organizations_orgid_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX organizations_orgid_key ON public.organizations USING btree (orgid);

--
-- Name: problem_group_members; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX problem_group_members ON public.problems USING btree (problem_group_id);

--
-- Name: problem_group_shortname_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX problem_group_shortname_key ON public.problem_groups USING btree (shortname);

--
-- Name: problem_groups_groupid_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX problem_groups_groupid_key ON public.problem_groups USING btree (groupid);

--
-- Name: problems_uid_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX problems_uid_key ON public.problems USING btree (uid);

--
-- Name: uidx_pvp_ready_checks_pending_user1; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uidx_pvp_ready_checks_pending_user1 ON public.pvp_ready_checks USING btree (user1_id) WHERE ((status)::text = 'pending'::text);

--
-- Name: uidx_pvp_ready_checks_pending_user2; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uidx_pvp_ready_checks_pending_user2 ON public.pvp_ready_checks USING btree (user2_id) WHERE ((status)::text = 'pending'::text);

--
-- Name: users_userid_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX users_userid_key ON public.users USING btree (userid);

--
-- Name: contest_registrations contest_transition; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER contest_transition AFTER UPDATE OF left_at ON public.contest_registrations FOR EACH ROW WHEN (((old.left_at IS NULL) <> (new.left_at IS NULL))) EXECUTE FUNCTION public.log_contest_transition();

--
-- Name: blogs expire_urls; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER expire_urls AFTER INSERT OR DELETE OR UPDATE OF slug, is_public ON public.blogs FOR EACH STATEMENT EXECUTE FUNCTION public.advance_url_revision();

--
-- Name: contests expire_urls; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER expire_urls AFTER INSERT OR DELETE OR UPDATE OF key ON public.contests FOR EACH STATEMENT EXECUTE FUNCTION public.advance_url_revision();

--
-- Name: organizations expire_urls; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER expire_urls AFTER INSERT OR DELETE OR UPDATE OF slug ON public.organizations FOR EACH STATEMENT EXECUTE FUNCTION public.advance_url_revision();

--
-- Name: problem_groups expire_urls; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER expire_urls AFTER INSERT OR DELETE OR UPDATE ON public.problem_groups FOR EACH STATEMENT EXECUTE FUNCTION public.advance_url_revision();

--
-- Name: problems expire_urls; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER expire_urls AFTER INSERT OR DELETE OR UPDATE OF code, is_public, is_organization_private, organization_id, publish_date ON public.problems FOR EACH STATEMENT EXECUTE FUNCTION public.advance_url_revision();

--
-- Name: problems group_binding; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER group_binding BEFORE INSERT OR UPDATE OF problem_group, problem_group_id ON public.problems FOR EACH ROW EXECUTE FUNCTION public.sync_problem_group();

--
-- Name: problem_groups group_label; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER group_label AFTER UPDATE OF name ON public.problem_groups FOR EACH ROW WHEN (((old.name)::text IS DISTINCT FROM (new.name)::text)) EXECUTE FUNCTION public.sync_problem_group();

--
-- Name: problem_groups group_shortname; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER group_shortname BEFORE INSERT OR UPDATE ON public.problem_groups FOR EACH ROW EXECUTE FUNCTION public.generate_group_shortname();

--
-- Name: contests immutable_contestid; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER immutable_contestid BEFORE UPDATE ON public.contests FOR EACH ROW EXECUTE FUNCTION public.guard_immutable_entity_hex64_id('contestid');

--
-- Name: problem_groups immutable_groupid; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER immutable_groupid BEFORE UPDATE ON public.problem_groups FOR EACH ROW EXECUTE FUNCTION public.guard_immutable_entity_hex64_id('groupid');

--
-- Name: organizations immutable_orgid; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER immutable_orgid BEFORE UPDATE ON public.organizations FOR EACH ROW EXECUTE FUNCTION public.guard_immutable_entity_hex64_id('orgid');

--
-- Name: users immutable_userid; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER immutable_userid BEFORE UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION public.guard_immutable_entity_hex64_id('userid');

--
-- Name: problems issue_uid; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER issue_uid AFTER INSERT OR UPDATE ON public.problems FOR EACH ROW EXECUTE FUNCTION public.guard_problem_identity();

--
-- Name: blogs release_name; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER release_name AFTER DELETE OR UPDATE OF slug ON public.blogs FOR EACH ROW EXECUTE FUNCTION public.remember_shortname('slug');

--
-- Name: contests release_name; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER release_name AFTER DELETE OR UPDATE OF key ON public.contests FOR EACH ROW EXECUTE FUNCTION public.remember_shortname('key');

--
-- Name: organizations release_name; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER release_name AFTER DELETE OR UPDATE OF slug ON public.organizations FOR EACH ROW EXECUTE FUNCTION public.remember_shortname('slug');

--
-- Name: problems release_name; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER release_name AFTER DELETE OR UPDATE OF code ON public.problems FOR EACH ROW EXECUTE FUNCTION public.remember_shortname('code');

--
-- Name: problem_identity reserve_uid; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER reserve_uid BEFORE DELETE OR UPDATE ON public.problem_identity FOR EACH ROW EXECUTE FUNCTION public.guard_problem_identity();

--
-- Name: admin_audit_logs admin_audit_logs_actor_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_audit_logs
    ADD CONSTRAINT admin_audit_logs_actor_user_id_fkey FOREIGN KEY (actor_user_id) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: audit_logs audit_logs_actor_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_logs
    ADD CONSTRAINT audit_logs_actor_id_fkey FOREIGN KEY (actor_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: blog_post_authors blog_post_authors_blog_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blog_post_authors
    ADD CONSTRAINT blog_post_authors_blog_id_fkey FOREIGN KEY (blog_id) REFERENCES public.blogs(id) ON DELETE CASCADE;

--
-- Name: blog_post_authors blog_post_authors_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blog_post_authors
    ADD CONSTRAINT blog_post_authors_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: blog_post_tags blog_post_tags_blog_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blog_post_tags
    ADD CONSTRAINT blog_post_tags_blog_id_fkey FOREIGN KEY (blog_id) REFERENCES public.blogs(id) ON DELETE CASCADE;

--
-- Name: blog_post_tags blog_post_tags_tag_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blog_post_tags
    ADD CONSTRAINT blog_post_tags_tag_id_fkey FOREIGN KEY (tag_id) REFERENCES public.blog_tags(id) ON DELETE CASCADE;

--
-- Name: blogs blogs_organization_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blogs
    ADD CONSTRAINT blogs_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE SET NULL;

--
-- Name: blogs blogs_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blogs
    ADD CONSTRAINT blogs_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: chat_channel_members chat_channel_members_channel_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_channel_members
    ADD CONSTRAINT chat_channel_members_channel_id_fkey FOREIGN KEY (channel_id) REFERENCES public.chat_channels(id) ON DELETE CASCADE;

--
-- Name: chat_channel_members chat_channel_members_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_channel_members
    ADD CONSTRAINT chat_channel_members_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: chat_channels chat_channels_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_channels
    ADD CONSTRAINT chat_channels_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: chat_channels chat_channels_organization_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_channels
    ADD CONSTRAINT chat_channels_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE CASCADE;

--
-- Name: chat_channels chat_channels_pvp_match_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_channels
    ADD CONSTRAINT chat_channels_pvp_match_id_fkey FOREIGN KEY (pvp_match_id) REFERENCES public.pvp_matches(id) ON DELETE CASCADE;

--
-- Name: chat_message_reactions chat_message_reactions_message_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_message_reactions
    ADD CONSTRAINT chat_message_reactions_message_id_fkey FOREIGN KEY (message_id) REFERENCES public.chat_messages(id) ON DELETE CASCADE;

--
-- Name: chat_message_reactions chat_message_reactions_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_message_reactions
    ADD CONSTRAINT chat_message_reactions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: chat_messages chat_messages_channel_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_messages
    ADD CONSTRAINT chat_messages_channel_id_fkey FOREIGN KEY (channel_id) REFERENCES public.chat_channels(id) ON DELETE CASCADE;

--
-- Name: chat_messages chat_messages_clarification_owner_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_messages
    ADD CONSTRAINT chat_messages_clarification_owner_id_fkey FOREIGN KEY (clarification_owner_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: chat_messages chat_messages_deleted_by_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_messages
    ADD CONSTRAINT chat_messages_deleted_by_user_id_fkey FOREIGN KEY (deleted_by_user_id) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: chat_messages chat_messages_pinned_by_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_messages
    ADD CONSTRAINT chat_messages_pinned_by_user_id_fkey FOREIGN KEY (pinned_by_user_id) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: chat_messages chat_messages_reply_to_message_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_messages
    ADD CONSTRAINT chat_messages_reply_to_message_id_fkey FOREIGN KEY (reply_to_message_id) REFERENCES public.chat_messages(id) ON DELETE SET NULL;

--
-- Name: chat_messages chat_messages_sender_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_messages
    ADD CONSTRAINT chat_messages_sender_user_id_fkey FOREIGN KEY (sender_user_id) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: chat_mutes chat_mutes_channel_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_mutes
    ADD CONSTRAINT chat_mutes_channel_id_fkey FOREIGN KEY (channel_id) REFERENCES public.chat_channels(id) ON DELETE CASCADE;

--
-- Name: chat_mutes chat_mutes_lifted_by_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_mutes
    ADD CONSTRAINT chat_mutes_lifted_by_user_id_fkey FOREIGN KEY (lifted_by_user_id) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: chat_mutes chat_mutes_muted_by_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_mutes
    ADD CONSTRAINT chat_mutes_muted_by_user_id_fkey FOREIGN KEY (muted_by_user_id) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: chat_mutes chat_mutes_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_mutes
    ADD CONSTRAINT chat_mutes_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: chat_user_blocks chat_user_blocks_blocked_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_user_blocks
    ADD CONSTRAINT chat_user_blocks_blocked_user_id_fkey FOREIGN KEY (blocked_user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: chat_user_blocks chat_user_blocks_blocker_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.chat_user_blocks
    ADD CONSTRAINT chat_user_blocks_blocker_user_id_fkey FOREIGN KEY (blocker_user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: comments comments_blog_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.comments
    ADD CONSTRAINT comments_blog_id_fkey FOREIGN KEY (blog_id) REFERENCES public.blogs(id) ON DELETE CASCADE;

--
-- Name: comments comments_parent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.comments
    ADD CONSTRAINT comments_parent_id_fkey FOREIGN KEY (parent_id) REFERENCES public.comments(id) ON DELETE CASCADE;

--
-- Name: comments comments_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.comments
    ADD CONSTRAINT comments_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id) ON DELETE CASCADE;

--
-- Name: comments comments_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.comments
    ADD CONSTRAINT comments_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: contest_announcements contest_announcements_author_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_announcements
    ADD CONSTRAINT contest_announcements_author_id_fkey FOREIGN KEY (author_id) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: contest_announcements contest_announcements_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_announcements
    ADD CONSTRAINT contest_announcements_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_anticheat_bans contest_anticheat_bans_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_bans
    ADD CONSTRAINT contest_anticheat_bans_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_anticheat_bans contest_anticheat_bans_unbanned_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_bans
    ADD CONSTRAINT contest_anticheat_bans_unbanned_by_fkey FOREIGN KEY (unbanned_by) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: contest_anticheat_bans contest_anticheat_bans_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_bans
    ADD CONSTRAINT contest_anticheat_bans_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: contest_anticheat_flags contest_anticheat_flags_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_flags
    ADD CONSTRAINT contest_anticheat_flags_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_anticheat_flags contest_anticheat_flags_matched_submission_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_flags
    ADD CONSTRAINT contest_anticheat_flags_matched_submission_id_fkey FOREIGN KEY (matched_submission_id) REFERENCES public.submissions(id) ON DELETE CASCADE;

--
-- Name: contest_anticheat_flags contest_anticheat_flags_matched_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_flags
    ADD CONSTRAINT contest_anticheat_flags_matched_user_id_fkey FOREIGN KEY (matched_user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: contest_anticheat_flags contest_anticheat_flags_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_flags
    ADD CONSTRAINT contest_anticheat_flags_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id) ON DELETE CASCADE;

--
-- Name: contest_anticheat_flags contest_anticheat_flags_reviewed_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_flags
    ADD CONSTRAINT contest_anticheat_flags_reviewed_by_fkey FOREIGN KEY (reviewed_by) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: contest_anticheat_flags contest_anticheat_flags_submission_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_flags
    ADD CONSTRAINT contest_anticheat_flags_submission_id_fkey FOREIGN KEY (submission_id) REFERENCES public.submissions(id) ON DELETE CASCADE;

--
-- Name: contest_anticheat_flags contest_anticheat_flags_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_anticheat_flags
    ADD CONSTRAINT contest_anticheat_flags_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: contest_authors contest_authors_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_authors
    ADD CONSTRAINT contest_authors_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_authors contest_authors_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_authors
    ADD CONSTRAINT contest_authors_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: contest_banned_judges contest_banned_judges_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_banned_judges
    ADD CONSTRAINT contest_banned_judges_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_banned_judges contest_banned_judges_judge_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_banned_judges
    ADD CONSTRAINT contest_banned_judges_judge_id_fkey FOREIGN KEY (judge_id) REFERENCES public.judge_judge(id) ON DELETE CASCADE;

--
-- Name: contest_banned_users contest_banned_users_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_banned_users
    ADD CONSTRAINT contest_banned_users_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_banned_users contest_banned_users_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_banned_users
    ADD CONSTRAINT contest_banned_users_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: contest_clarifications contest_clarifications_answered_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_clarifications
    ADD CONSTRAINT contest_clarifications_answered_by_fkey FOREIGN KEY (answered_by) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: contest_clarifications contest_clarifications_author_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_clarifications
    ADD CONSTRAINT contest_clarifications_author_id_fkey FOREIGN KEY (author_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: contest_clarifications contest_clarifications_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_clarifications
    ADD CONSTRAINT contest_clarifications_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_clarifications contest_clarifications_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_clarifications
    ADD CONSTRAINT contest_clarifications_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id) ON DELETE SET NULL;

--
-- Name: contest_curators contest_curators_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_curators
    ADD CONSTRAINT contest_curators_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_curators contest_curators_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_curators
    ADD CONSTRAINT contest_curators_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: contest_excluded_ratings contest_excluded_ratings_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_excluded_ratings
    ADD CONSTRAINT contest_excluded_ratings_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_excluded_ratings contest_excluded_ratings_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_excluded_ratings
    ADD CONSTRAINT contest_excluded_ratings_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: contest_private_users contest_private_users_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_private_users
    ADD CONSTRAINT contest_private_users_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_private_users contest_private_users_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_private_users
    ADD CONSTRAINT contest_private_users_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: contest_problems contest_problems_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_problems
    ADD CONSTRAINT contest_problems_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_problems contest_problems_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_problems
    ADD CONSTRAINT contest_problems_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id) ON DELETE CASCADE;

--
-- Name: contest_registrations contest_registrations_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_registrations
    ADD CONSTRAINT contest_registrations_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_registrations contest_registrations_organization_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_registrations
    ADD CONSTRAINT contest_registrations_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE SET NULL;

--
-- Name: contest_registrations contest_registrations_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_registrations
    ADD CONSTRAINT contest_registrations_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: contest_scoreboard_viewers contest_scoreboard_viewers_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_scoreboard_viewers
    ADD CONSTRAINT contest_scoreboard_viewers_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_scoreboard_viewers contest_scoreboard_viewers_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_scoreboard_viewers
    ADD CONSTRAINT contest_scoreboard_viewers_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: contest_testers contest_testers_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_testers
    ADD CONSTRAINT contest_testers_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: contest_testers contest_testers_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contest_testers
    ADD CONSTRAINT contest_testers_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: contests contests_organization_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.contests
    ADD CONSTRAINT contests_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE SET NULL;

--
-- Name: group_permissions group_permissions_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_permissions
    ADD CONSTRAINT group_permissions_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.auth_groups(id) ON DELETE CASCADE;

--
-- Name: group_permissions group_permissions_permission_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_permissions
    ADD CONSTRAINT group_permissions_permission_id_fkey FOREIGN KEY (permission_id) REFERENCES public.permissions(id) ON DELETE CASCADE;

--
-- Name: ide_cloud_files ide_cloud_files_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ide_cloud_files
    ADD CONSTRAINT ide_cloud_files_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: judge_blogposttranslation judge_blogposttranslation_blogpost_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_blogposttranslation
    ADD CONSTRAINT judge_blogposttranslation_blogpost_id_fkey FOREIGN KEY (blogpost_id) REFERENCES public.blogs(id) ON DELETE CASCADE;

--
-- Name: judge_contesttranslation judge_contesttranslation_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_contesttranslation
    ADD CONSTRAINT judge_contesttranslation_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE CASCADE;

--
-- Name: judge_organizationtranslation judge_organizationtranslation_organization_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_organizationtranslation
    ADD CONSTRAINT judge_organizationtranslation_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE CASCADE;

--
-- Name: judge_problemtranslation judge_problemtranslation_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.judge_problemtranslation
    ADD CONSTRAINT judge_problemtranslation_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id) ON DELETE CASCADE;

--
-- Name: media_files media_files_owner_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.media_files
    ADD CONSTRAINT media_files_owner_user_id_fkey FOREIGN KEY (owner_user_id) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: media_files media_files_uploader_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.media_files
    ADD CONSTRAINT media_files_uploader_id_fkey FOREIGN KEY (uploader_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: organization_admins organization_admins_organization_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_admins
    ADD CONSTRAINT organization_admins_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE CASCADE;

--
-- Name: organization_admins organization_admins_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_admins
    ADD CONSTRAINT organization_admins_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: organization_join_requests organization_join_requests_organization_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_join_requests
    ADD CONSTRAINT organization_join_requests_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE CASCADE;

--
-- Name: organization_join_requests organization_join_requests_reviewed_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_join_requests
    ADD CONSTRAINT organization_join_requests_reviewed_by_fkey FOREIGN KEY (reviewed_by) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: organization_join_requests organization_join_requests_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_join_requests
    ADD CONSTRAINT organization_join_requests_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: organization_members organization_members_organization_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_members
    ADD CONSTRAINT organization_members_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE CASCADE;

--
-- Name: organization_members organization_members_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_members
    ADD CONSTRAINT organization_members_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: organization_problem_tags organization_problem_tags_organization_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_problem_tags
    ADD CONSTRAINT organization_problem_tags_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE CASCADE;

--
-- Name: organization_quota_grants organization_quota_grants_organization_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.organization_quota_grants
    ADD CONSTRAINT organization_quota_grants_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE CASCADE;

--
-- Name: problem_authors problem_authors_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_authors
    ADD CONSTRAINT problem_authors_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id) ON DELETE CASCADE;

--
-- Name: problem_authors problem_authors_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_authors
    ADD CONSTRAINT problem_authors_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: problem_banned_users problem_banned_users_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_banned_users
    ADD CONSTRAINT problem_banned_users_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id) ON DELETE CASCADE;

--
-- Name: problem_banned_users problem_banned_users_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_banned_users
    ADD CONSTRAINT problem_banned_users_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: problem_curators problem_curators_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_curators
    ADD CONSTRAINT problem_curators_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id) ON DELETE CASCADE;

--
-- Name: problem_curators problem_curators_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_curators
    ADD CONSTRAINT problem_curators_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: problem_data problem_data_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_data
    ADD CONSTRAINT problem_data_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id) ON DELETE CASCADE;

--
-- Name: problem_testcases problem_testcases_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_testcases
    ADD CONSTRAINT problem_testcases_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id) ON DELETE CASCADE;

--
-- Name: problem_testers problem_testers_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_testers
    ADD CONSTRAINT problem_testers_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id) ON DELETE CASCADE;

--
-- Name: problem_testers problem_testers_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problem_testers
    ADD CONSTRAINT problem_testers_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: problems problems_author_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problems
    ADD CONSTRAINT problems_author_id_fkey FOREIGN KEY (author_id) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: problems problems_organization_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problems
    ADD CONSTRAINT problems_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE SET NULL;

--
-- Name: problems problems_problem_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.problems
    ADD CONSTRAINT problems_problem_group_id_fkey FOREIGN KEY (problem_group_id) REFERENCES public.problem_groups(id);

--
-- Name: profiles profiles_current_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.profiles
    ADD CONSTRAINT profiles_current_contest_id_fkey FOREIGN KEY (current_contest_id) REFERENCES public.contests(id) ON DELETE SET NULL;

--
-- Name: profiles profiles_current_organization_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.profiles
    ADD CONSTRAINT profiles_current_organization_id_fkey FOREIGN KEY (current_organization_id) REFERENCES public.organizations(id) ON DELETE SET NULL;

--
-- Name: profiles profiles_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.profiles
    ADD CONSTRAINT profiles_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: pvp_match_participants pvp_match_participants_match_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_match_participants
    ADD CONSTRAINT pvp_match_participants_match_id_fkey FOREIGN KEY (match_id) REFERENCES public.pvp_matches(id) ON DELETE CASCADE;

--
-- Name: pvp_match_participants pvp_match_participants_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_match_participants
    ADD CONSTRAINT pvp_match_participants_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: pvp_matches pvp_matches_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_matches
    ADD CONSTRAINT pvp_matches_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id);

--
-- Name: pvp_matches pvp_matches_winner_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_matches
    ADD CONSTRAINT pvp_matches_winner_user_id_fkey FOREIGN KEY (winner_user_id) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: pvp_point_ledger pvp_point_ledger_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_point_ledger
    ADD CONSTRAINT pvp_point_ledger_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: pvp_queue_entries pvp_queue_entries_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_queue_entries
    ADD CONSTRAINT pvp_queue_entries_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: pvp_ready_checks pvp_ready_checks_match_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_ready_checks
    ADD CONSTRAINT pvp_ready_checks_match_id_fkey FOREIGN KEY (match_id) REFERENCES public.pvp_matches(id) ON DELETE SET NULL;

--
-- Name: pvp_ready_checks pvp_ready_checks_user1_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_ready_checks
    ADD CONSTRAINT pvp_ready_checks_user1_id_fkey FOREIGN KEY (user1_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: pvp_ready_checks pvp_ready_checks_user2_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pvp_ready_checks
    ADD CONSTRAINT pvp_ready_checks_user2_id_fkey FOREIGN KEY (user2_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: submission_testcases submission_testcases_submission_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.submission_testcases
    ADD CONSTRAINT submission_testcases_submission_id_fkey FOREIGN KEY (submission_id) REFERENCES public.submissions(id) ON DELETE CASCADE;

--
-- Name: submissions submissions_contest_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.submissions
    ADD CONSTRAINT submissions_contest_id_fkey FOREIGN KEY (contest_id) REFERENCES public.contests(id) ON DELETE SET NULL;

--
-- Name: submissions submissions_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.submissions
    ADD CONSTRAINT submissions_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id) ON DELETE CASCADE;

--
-- Name: submissions submissions_pvp_match_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.submissions
    ADD CONSTRAINT submissions_pvp_match_id_fkey FOREIGN KEY (pvp_match_id) REFERENCES public.pvp_matches(id) ON DELETE SET NULL;

--
-- Name: submissions submissions_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.submissions
    ADD CONSTRAINT submissions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: system_error_logs system_error_logs_resolved_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.system_error_logs
    ADD CONSTRAINT system_error_logs_resolved_by_fkey FOREIGN KEY (resolved_by) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: system_error_logs system_error_logs_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.system_error_logs
    ADD CONSTRAINT system_error_logs_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- Name: testcases testcases_problem_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.testcases
    ADD CONSTRAINT testcases_problem_id_fkey FOREIGN KEY (problem_id) REFERENCES public.problems(id) ON DELETE CASCADE;

--
-- Name: ticket_messages ticket_messages_ticket_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ticket_messages
    ADD CONSTRAINT ticket_messages_ticket_id_fkey FOREIGN KEY (ticket_id) REFERENCES public.tickets(id) ON DELETE CASCADE;

--
-- Name: ticket_messages ticket_messages_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ticket_messages
    ADD CONSTRAINT ticket_messages_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: tickets tickets_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tickets
    ADD CONSTRAINT tickets_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: upload_sessions upload_sessions_target_uid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.upload_sessions
    ADD CONSTRAINT upload_sessions_target_uid_fkey FOREIGN KEY (target_uid) REFERENCES public.problem_identity(uid);

--
-- Name: upload_sessions upload_sessions_uploader_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.upload_sessions
    ADD CONSTRAINT upload_sessions_uploader_id_fkey FOREIGN KEY (uploader_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: user_2fa user_2fa_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_2fa
    ADD CONSTRAINT user_2fa_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: user_avatars user_avatars_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_avatars
    ADD CONSTRAINT user_avatars_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: user_daily_checkins user_daily_checkins_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_daily_checkins
    ADD CONSTRAINT user_daily_checkins_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: user_groups user_groups_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_groups
    ADD CONSTRAINT user_groups_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.auth_groups(id) ON DELETE CASCADE;

--
-- Name: user_groups user_groups_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_groups
    ADD CONSTRAINT user_groups_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: user_permissions user_permissions_permission_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_permissions
    ADD CONSTRAINT user_permissions_permission_id_fkey FOREIGN KEY (permission_id) REFERENCES public.permissions(id) ON DELETE CASCADE;

--
-- Name: user_permissions user_permissions_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_permissions
    ADD CONSTRAINT user_permissions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: user_tokens user_tokens_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_tokens
    ADD CONSTRAINT user_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: user_webauthn_credentials user_webauthn_credentials_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_webauthn_credentials
    ADD CONSTRAINT user_webauthn_credentials_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

--
-- Name: users users_verified_by_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_verified_by_user_id_fkey FOREIGN KEY (verified_by_user_id) REFERENCES public.users(id) ON DELETE SET NULL;

--
-- PostgreSQL database dump complete
--

-- Seed baseline permissions
INSERT INTO permissions (codename, name) VALUES
    ('edit_all_post', 'Edit all posts'),
    ('create_blog_post', 'Create blog posts'),
    ('edit_own_blog_post', 'Edit own blog posts'),
    ('edit_all_blog_post', 'Edit all blog posts'),
    ('change_blogpost', 'Change blog posts'),
    ('override_comment_lock', 'Override comment lock'),
    ('view_all_user_comment', 'View all user comments'),
    ('see_private_contest', 'See private contests'),
    ('edit_own_contest', 'Edit own contests'),
    ('edit_all_contest', 'Edit all contests'),
    ('clone_contest', 'Clone contest'),
    ('moss_contest', 'MOSS contest'),
    ('contest_rating', 'Rate contests'),
    ('contest_access_code', 'Contest access codes'),
    ('create_private_contest', 'Create private contest'),
    ('contest_balloons', 'Access balloons'),
    ('change_user', 'Change user details'),
    ('view_organization', 'View organizations'),
    ('edit_all_organization', 'Edit all organizations'),
    ('change_submission', 'Rejudge/edit submissions'),
    ('see_private_submission', 'See private submissions'),
    ('view_all_submission', 'View all submissions'),
    ('rejudge_submission', 'Rejudge submission'),
    ('abort_submission', 'Abort submission'),
    ('resubmit_other', 'Resubmit other user code'),
    ('see_all_submission', 'See all submissions in contest'),
    ('see_private_problem', 'See private problems'),
    ('edit_own_problem', 'Edit own problems'),
    ('edit_all_problem', 'Edit all problems'),
    ('change_public_visibility', 'Change public visibility'),
    ('create_org_problem', 'Create org problem'),
    ('pdf_statement', 'Generate PDF statements'),
    ('view_signals', 'View system signals'),
    ('test_problem', 'Test problem testcases'),
    ('download_problem', 'Download problem data'),
    ('clone_problem', 'Clone problems'),
    ('ban_user', 'Ban user'),
    ('mute_user', 'Mute user'),
    ('change_user_notes', 'Edit user notes'),
    ('impersonate_user', 'Impersonate user'),
    ('admin_impersonate', 'Staff user impersonation'),
    ('post_ticket', 'Create help tickets'),
    ('view_ticket', 'View help tickets'),
    ('reply_ticket', 'Reply to help tickets'),
    ('manage_ticket', 'Manage and assign tickets'),
    ('manage_api_tokens', 'Manage API tokens'),
    ('view_judge', 'View judge status'),
    ('change_judge', 'Manage judge servers'),
    ('manage_judges', 'Manage judge daemon connections'),
    ('can_upload_image', 'Upload media'),
    ('view_user', 'View user details'),
    ('add_user', 'Add user'),
    ('delete_user', 'Delete user'),
    ('change_profile', 'Change user profile'),
    ('view_group', 'View RBAC groups'),
    ('add_group', 'Add RBAC group'),
    ('change_group', 'Change RBAC group'),
    ('delete_group', 'Delete RBAC group')
ON CONFLICT (codename) DO NOTHING;

-- Seed default problem groups
INSERT INTO problem_groups (name, description) VALUES
    ('Introductory', 'Beginner and warm-up problems'),
    ('Algorithms', 'Core algorithmic challenges'),
    ('Data Structures', 'Trees, heaps, segment trees, and Fenwick trees'),
    ('Dynamic Programming', 'DP state design and optimizations'),
    ('Graph Theory', 'Shortest paths, flows, matching, and traversal'),
    ('Mathematics', 'Number theory, combinatorics, and linear algebra'),
    ('Olympiad', 'National and international olympiad tasks'),
    ('Contest Archive', 'Past rated contest problems')
ON CONFLICT (name) DO NOTHING;

-- Seed default primary judge placeholder
INSERT INTO judge_judge (name, auth_key, is_blocked, online, ping_ms, load, description, storage_roots, grading_slots, languages)
VALUES ('tyyoj-judge-1', 'judge-secret-key-tyyoj', False, True, 1.2, 0.05, 'Primary Linux Sandbox Judge (ptrace/seccomp)', '/var/problems', 2, '["c", "cpp", "python3", "rust", "go", "java"]'::jsonb)
ON CONFLICT (name) DO NOTHING;

-- Seed default blog tags
INSERT INTO blog_tags (slug, name, name_vi, description) VALUES
    ('problem-editorials', 'Problem Editorials', 'Lời Giải Chi Tiết', 'Detailed algorithmic solutions and complexity analyses for TYYOJ problems.'),
    ('contest-recaps', 'Contest Recaps', 'Tổng Kết Kỳ Thi', 'Contest recaps, standout performances, and post-round breakdowns.'),
    ('olympiad-announcements', 'Olympiad Announcements', 'Thông Báo Kỳ Thi', 'Official schedules, announcements, and platform updates.')
ON CONFLICT (slug) DO NOTHING;

-- Seed default runtime configuration
INSERT INTO misc_config (key, value) VALUES
    ('base_url', ''),
    ('chat_contest_enabled', 'true'),
    ('chat_dm_enabled', 'true'),
    ('chat_enabled', 'true'),
    ('chat_global_enabled', 'true'),
    ('chat_max_message_len', '4000'),
    ('chat_org_enabled', 'true'),
    ('chat_pvp_enabled', 'true'),
    ('chat_rate_limit_count', '5'),
    ('chat_rate_limit_window_secs', '5'),
    ('checkin_enabled', 'true'),
    ('daily_checkin_rewards', '[10, 15, 20, 25, 30, 40, 60]'),
    ('media_base_url', ''),
    ('pvp_1v1_draw_penalty_points', '5'),
    ('pvp_1v1_duration_secs', '3600'),
    ('pvp_1v1_stake_points', '20'),
    ('pvp_disconnect_grace_secs', '300'),
    ('pvp_enabled', 'true'),
    ('pvp_ready_check_secs', '15'),
    ('pvp_ready_penalty_base_secs', '15'),
    ('pvp_ready_penalty_max_secs', '86400'),
    ('pvp_wrong_sub_penalty_secs', '300'),
    ('smtp_verification_status', 'in_development'),
    ('verified_storage_quota_bytes', '52428800')
ON CONFLICT (key) DO NOTHING;

-- Seed default singleton cloudflared config, global chat lobby, and URL revision counter
INSERT INTO cloudflared_config (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

INSERT INTO chat_channels (channel_type, channel_key, title) VALUES ('global', 'global:lobby', 'Global Lobby') ON CONFLICT DO NOTHING;

INSERT INTO url_revision (singleton, revision) VALUES (true, 0) ON CONFLICT DO NOTHING;
