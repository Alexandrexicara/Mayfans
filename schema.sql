CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE IF NOT EXISTS users (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 email VARCHAR(254) NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 display_name VARCHAR(60) NOT NULL,
 role VARCHAR(16) NOT NULL CHECK (role IN ('admin','creator','fan')),
 birth_date DATE NOT NULL,
 status VARCHAR(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','deleted')),
 terms_accepted_at TIMESTAMPTZ NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS creator_profiles (
 user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 slug VARCHAR(90) NOT NULL UNIQUE,
 bio VARCHAR(1000) NOT NULL DEFAULT '',
 avatar_url TEXT,
 cover_url TEXT,
 monthly_price_cents INTEGER NOT NULL DEFAULT 999 CHECK(monthly_price_cents BETWEEN 500 AND 1000000),
 is_verified BOOLEAN NOT NULL DEFAULT FALSE,
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS posts (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 creator_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 caption VARCHAR(3000) NOT NULL,
 visibility VARCHAR(16) NOT NULL CHECK(visibility IN ('public','subscribers')),
 media_url TEXT,
 status VARCHAR(16) NOT NULL DEFAULT 'published' CHECK(status IN ('draft','published','removed')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS posts_feed_idx ON posts(status,created_at DESC);
CREATE TABLE IF NOT EXISTS subscriptions (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 creator_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 subscriber_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 status VARCHAR(24) NOT NULL CHECK(status IN ('pending_payment','active','cancelled','expired')),
 price_cents INTEGER NOT NULL CHECK(price_cents >= 0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 UNIQUE(creator_id,subscriber_id),
 CHECK(creator_id <> subscriber_id)
);
CREATE INDEX IF NOT EXISTS subscriptions_access_idx ON subscriptions(creator_id,subscriber_id,status);

CREATE TABLE IF NOT EXISTS messages (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 sender_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 recipient_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 5000),
 read_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 CHECK(sender_id <> recipient_id)
);
CREATE INDEX IF NOT EXISTS messages_thread_idx ON messages(sender_id,recipient_id,created_at DESC);
CREATE TABLE IF NOT EXISTS creator_events (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 creator_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 title VARCHAR(160) NOT NULL,
 description VARCHAR(2000) NOT NULL DEFAULT '',
 starts_at TIMESTAMPTZ NOT NULL,
 ends_at TIMESTAMPTZ,
 event_type VARCHAR(20) NOT NULL DEFAULT 'post' CHECK(event_type IN ('post','live','call','other')),
 visibility VARCHAR(16) NOT NULL DEFAULT 'subscribers' CHECK(visibility IN ('public','subscribers')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 CHECK(ends_at IS NULL OR ends_at > starts_at)
);
CREATE INDEX IF NOT EXISTS creator_events_date_idx ON creator_events(creator_id,starts_at);
CREATE TABLE IF NOT EXISTS call_sessions (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 creator_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 fan_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 status VARCHAR(20) NOT NULL DEFAULT 'requested' CHECK(status IN ('requested','accepted','rejected','ended','live')),
 offer JSONB,
 answer JSONB,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 CHECK(creator_id <> fan_id)
);
CREATE TABLE IF NOT EXISTS call_signals (
 id BIGSERIAL PRIMARY KEY,
 call_id UUID NOT NULL REFERENCES call_sessions(id) ON DELETE CASCADE,
 sender_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 payload JSONB NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS call_signals_poll_idx ON call_signals(call_id,id);
CREATE TABLE IF NOT EXISTS media_assets (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 public_id TEXT NOT NULL,
 secure_url TEXT NOT NULL,
 resource_type VARCHAR(12) NOT NULL CHECK(resource_type IN ('image','video','raw')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
