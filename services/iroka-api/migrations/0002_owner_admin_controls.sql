ALTER TABLE users
    ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT false;

CREATE UNIQUE INDEX IF NOT EXISTS users_email_lower_unique
    ON users (lower(email));

CREATE UNIQUE INDEX IF NOT EXISTS users_single_owner_unique
    ON users ((role)) WHERE role = 'owner';
