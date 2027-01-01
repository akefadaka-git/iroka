ALTER TABLE users
    ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN normalized_email VARCHAR(254) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin
        GENERATED ALWAYS AS (LOWER(email)) STORED,
    ADD UNIQUE INDEX users_email_lower_unique (normalized_email),
    ADD COLUMN owner_guard TINYINT
        GENERATED ALWAYS AS (CASE WHEN role = 'owner' THEN 1 ELSE NULL END) STORED,
    ADD UNIQUE INDEX users_single_owner_unique (owner_guard);
