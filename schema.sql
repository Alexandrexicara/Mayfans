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
