CREATE TABLE IF NOT EXISTS amharic_conversion_requests (
    id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    operation VARCHAR(24) NOT NULL,
    status ENUM('running','completed','failed') NOT NULL DEFAULT 'running',
    input_chars INT UNSIGNED NOT NULL DEFAULT 0,
    input_tokens INT UNSIGNED NOT NULL DEFAULT 0,
    output_tokens INT UNSIGNED NOT NULL DEFAULT 0,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY idx_amharic_user_daily (user_id, created_at),
    CONSTRAINT fk_amharic_conversion_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
