CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE IF NOT EXISTS users (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 email VARCHAR(254) NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 display_name VARCHAR(60) NOT NULL,
 avatar_url TEXT,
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
 monthly_price_cents INTEGER NOT NULL DEFAULT 0 CHECK(monthly_price_cents BETWEEN 0 AND 1000000),
 call_price_cents INTEGER NOT NULL DEFAULT 0 CHECK(call_price_cents=0 OR call_price_cents>=100),
 is_verified BOOLEAN NOT NULL DEFAULT FALSE,
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS creator_favorites (
 user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 creator_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 PRIMARY KEY(user_id,creator_id),
 CHECK(user_id<>creator_id)
);
CREATE INDEX IF NOT EXISTS creator_favorites_creator_idx ON creator_favorites(creator_id,created_at DESC);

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
 media_mode VARCHAR(10) NOT NULL DEFAULT 'video' CHECK(media_mode IN ('audio','video')),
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

CREATE TABLE IF NOT EXISTS live_sessions (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 creator_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 title VARCHAR(160) NOT NULL,
 description VARCHAR(1000) NOT NULL DEFAULT '',
 visibility VARCHAR(16) NOT NULL DEFAULT 'subscribers' CHECK(visibility IN ('public','subscribers')),
 status VARCHAR(16) NOT NULL DEFAULT 'live' CHECK(status IN ('live','ended')),
 started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 ended_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS live_sessions_active_idx ON live_sessions(status,started_at DESC);
CREATE TABLE IF NOT EXISTS live_participants (
 live_id UUID NOT NULL REFERENCES live_sessions(id) ON DELETE CASCADE,
 user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 PRIMARY KEY(live_id,user_id)
);
CREATE TABLE IF NOT EXISTS live_signals (
 id BIGSERIAL PRIMARY KEY,
 live_id UUID NOT NULL REFERENCES live_sessions(id) ON DELETE CASCADE,
 sender_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 recipient_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 payload JSONB NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS live_signals_delivery_idx ON live_signals(live_id,recipient_id,id);
CREATE TABLE IF NOT EXISTS payment_transactions (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 creator_id UUID REFERENCES users(id) ON DELETE SET NULL,
 subscription_id UUID REFERENCES subscriptions(id) ON DELETE SET NULL,
 provider VARCHAR(40) NOT NULL,
 provider_reference VARCHAR(200),
 amount_cents INTEGER NOT NULL CHECK(amount_cents > 0),
 currency CHAR(3) NOT NULL DEFAULT 'BRL',
 status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','refunded','cancelled')),
 payment_method VARCHAR(20) NOT NULL CHECK(payment_method IN ('pix','card')),
 metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 UNIQUE(provider,provider_reference)
);
CREATE TABLE IF NOT EXISTS payout_requests (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 creator_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 amount_cents INTEGER NOT NULL CHECK(amount_cents > 0),
 pix_key TEXT NOT NULL,
 status VARCHAR(20) NOT NULL DEFAULT 'requested' CHECK(status IN ('requested','processing','paid','rejected')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS payment_webhook_events (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 provider VARCHAR(40) NOT NULL,
 event_id VARCHAR(200) NOT NULL,
 received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 processed_at TIMESTAMPTZ,
 UNIQUE(provider,event_id)
);

ALTER TABLE posts ADD COLUMN IF NOT EXISTS media_asset_id UUID REFERENCES media_assets(id) ON DELETE SET NULL;


-- Mercado Pago: duas cobranças independentes (comissão da plataforma e plano do criador).
CREATE TABLE IF NOT EXISTS creator_mp_accounts (
 creator_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 mp_user_id VARCHAR(80) NOT NULL,
 nickname VARCHAR(160),
 access_token_enc TEXT NOT NULL,
 refresh_token_enc TEXT,
 expires_at TIMESTAMPTZ,
 connected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS mercadopago_oauth_attempts (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 creator_id UUID REFERENCES users(id) ON DELETE SET NULL,
 status VARCHAR(16) NOT NULL DEFAULT 'started' CHECK(status IN ('started','succeeded','failed')),
 stage VARCHAR(64) NOT NULL DEFAULT 'request',
 failure_code VARCHAR(120),
 failure_message TEXT,
 provider_error_code VARCHAR(120),
 provider_http_status INTEGER,
 started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS mercadopago_oauth_attempts_started_idx ON mercadopago_oauth_attempts(started_at DESC);
CREATE INDEX IF NOT EXISTS mercadopago_oauth_attempts_creator_idx ON mercadopago_oauth_attempts(creator_id,started_at DESC);
CREATE TABLE IF NOT EXISTS mercadopago_oauth_states (
 state_hash VARCHAR(64) PRIMARY KEY,
 creator_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 attempt_id UUID REFERENCES mercadopago_oauth_attempts(id) ON DELETE SET NULL,
 expires_at TIMESTAMPTZ NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE mercadopago_oauth_states ADD COLUMN IF NOT EXISTS attempt_id UUID REFERENCES mercadopago_oauth_attempts(id) ON DELETE SET NULL;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS commission_cents INTEGER NOT NULL DEFAULT 0;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS platform_payment_status VARCHAR(20) NOT NULL DEFAULT 'pending';
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS creator_payment_status VARCHAR(20) NOT NULL DEFAULT 'pending';
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS platform_payment_transaction_id UUID;
ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS creator_payment_transaction_id UUID;

ALTER TABLE payment_transactions DROP CONSTRAINT IF EXISTS payment_transactions_payment_method_check;
ALTER TABLE payment_transactions ADD CONSTRAINT payment_transactions_payment_method_check CHECK(payment_method IN ('pix','card','pix_or_card'));

ALTER TABLE mercadopago_oauth_states ADD COLUMN IF NOT EXISTS code_verifier_enc TEXT;

CREATE TABLE IF NOT EXISTS site_promotions (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 media_asset_id UUID NOT NULL REFERENCES media_assets(id) ON DELETE RESTRICT,
 title VARCHAR(160) NOT NULL,
 description VARCHAR(500) NOT NULL DEFAULT '',
 placement VARCHAR(24) NOT NULL CHECK(placement IN ('header','hero','sidebar_left','sidebar_right','footer')),
 link_url TEXT,
 is_active BOOLEAN NOT NULL DEFAULT TRUE,
 sort_order INTEGER NOT NULL DEFAULT 0,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS site_promotions_active_idx ON site_promotions(is_active,placement,sort_order,created_at DESC);

ALTER TABLE users ADD COLUMN IF NOT EXISTS verification_status VARCHAR(24) NOT NULL DEFAULT 'approved' CHECK (verification_status IN ('approved','pending','pending_review','rejected'));
ALTER TABLE users ADD COLUMN IF NOT EXISTS identity_feedback TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS cpf_hash CHAR(64);
CREATE UNIQUE INDEX IF NOT EXISTS users_cpf_hash_unique ON users(cpf_hash) WHERE cpf_hash IS NOT NULL;
CREATE TABLE IF NOT EXISTS identity_reviews (
 user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 cpf_hash CHAR(64) NOT NULL,
 document_type VARCHAR(16) NOT NULL CHECK(document_type IN ('rg','cnh','cpf','passport')),
 document_public_id TEXT NOT NULL,
 ai_result JSONB NOT NULL DEFAULT '{}'::jsonb,
 ai_confidence NUMERIC(4,3) NOT NULL DEFAULT 0,
 status VARCHAR(24) NOT NULL DEFAULT 'pending_review' CHECK(status IN ('pending_review','approved','rejected')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


-- Creator-controlled monetization: zero means free or included, paid values start at R$ 1,00.
ALTER TABLE creator_profiles ALTER COLUMN monthly_price_cents SET DEFAULT 0;
ALTER TABLE creator_profiles DROP CONSTRAINT IF EXISTS creator_profiles_monthly_price_cents_check;
ALTER TABLE creator_profiles ADD CONSTRAINT creator_profiles_monthly_price_cents_check CHECK(monthly_price_cents BETWEEN 0 AND 1000000);
ALTER TABLE creator_profiles ADD COLUMN IF NOT EXISTS call_price_cents INTEGER NOT NULL DEFAULT 0;
ALTER TABLE creator_profiles DROP CONSTRAINT IF EXISTS creator_profiles_call_price_cents_check;
ALTER TABLE creator_profiles ADD CONSTRAINT creator_profiles_call_price_cents_check CHECK(call_price_cents=0 OR call_price_cents>=100);
ALTER TABLE posts ADD COLUMN IF NOT EXISTS price_cents INTEGER NOT NULL DEFAULT 0;
ALTER TABLE live_sessions ADD COLUMN IF NOT EXISTS ticket_price_cents INTEGER NOT NULL DEFAULT 0;
ALTER TABLE call_sessions ADD COLUMN IF NOT EXISTS price_cents INTEGER NOT NULL DEFAULT 0;
ALTER TABLE call_sessions ADD COLUMN IF NOT EXISTS media_mode VARCHAR(10) NOT NULL DEFAULT 'video';
CREATE TABLE IF NOT EXISTS content_purchases (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 buyer_id UUID NOT NULL REFERENCES users(id),
 creator_id UUID NOT NULL REFERENCES users(id),
 post_id UUID REFERENCES posts(id),
 live_id UUID REFERENCES live_sessions(id),
 call_id UUID REFERENCES call_sessions(id),
 amount_cents INTEGER NOT NULL CHECK(amount_cents>0),
 commission_cents INTEGER NOT NULL DEFAULT 0,
 platform_payment_status VARCHAR(30) NOT NULL DEFAULT 'pending',
 creator_payment_status VARCHAR(30) NOT NULL DEFAULT 'pending',
 platform_payment_transaction_id UUID REFERENCES payment_transactions(id),
 creator_payment_transaction_id UUID REFERENCES payment_transactions(id),
 status VARCHAR(30) NOT NULL DEFAULT 'pending_payment',
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 CONSTRAINT content_purchases_one_target CHECK (((post_id IS NOT NULL)::int + (live_id IS NOT NULL)::int + (call_id IS NOT NULL)::int)=1)
);
CREATE UNIQUE INDEX IF NOT EXISTS content_purchases_buyer_post_unique ON content_purchases(buyer_id,post_id) WHERE post_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS content_purchases_buyer_live_unique ON content_purchases(buyer_id,live_id) WHERE live_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS content_purchases_buyer_call_unique ON content_purchases(buyer_id,call_id) WHERE call_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS content_purchases_creator_idx ON content_purchases(creator_id,created_at DESC);


-- Public preview covers remain visible, while original media stays authenticated and paywalled.
ALTER TABLE media_assets ADD COLUMN IF NOT EXISTS is_public_preview BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE posts ADD COLUMN IF NOT EXISTS cover_asset_id UUID REFERENCES media_assets(id) ON DELETE SET NULL;


-- Profile editing and durable financial audit after permanent account deletion.
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT;
CREATE TABLE IF NOT EXISTS deleted_account_audit (id UUID PRIMARY KEY DEFAULT gen_random_uuid(),former_user_id UUID NOT NULL,former_role VARCHAR(16) NOT NULL,deleted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),financial_records JSONB NOT NULL DEFAULT '{}'::jsonb);
CREATE INDEX IF NOT EXISTS deleted_account_audit_deleted_idx ON deleted_account_audit(deleted_at DESC);

ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_public_id TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS cover_url TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS cover_public_id TEXT;
ALTER TABLE creator_profiles ADD COLUMN IF NOT EXISTS cover_public_id TEXT;
