CREATE TABLE IF NOT EXISTS generative_requests (
 id BINARY(16) NOT NULL,
 user_id BINARY(16) NOT NULL,
 conversation_id BINARY(16) NOT NULL,
 status ENUM('streaming','completed','cancelled','failed') NOT NULL DEFAULT 'streaming',
 input_tokens INT UNSIGNED NOT NULL DEFAULT 0,
 output_tokens INT UNSIGNED NOT NULL DEFAULT 0,
 cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
 error_code VARCHAR(64) NULL,
 created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
 PRIMARY KEY(id),
 KEY idx_generative_user_daily(user_id,created_at),
 KEY idx_generative_conversation(conversation_id,created_at),
 CONSTRAINT fk_generative_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
 CONSTRAINT fk_generative_conversation FOREIGN KEY(conversation_id) REFERENCES conversations(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
