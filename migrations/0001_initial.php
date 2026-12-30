<?php
declare(strict_types=1);

/*
 * MySQL 8.0.32 / InnoDB schema. CREATE TABLE IF NOT EXISTS makes an
 * interrupted DDL run safe to retry; MySQL DDL implicitly commits.
 */
return static function (PDO $pdo): void {
    $ddl = [
        "CREATE TABLE IF NOT EXISTS users (
            id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
            email VARCHAR(254) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
            display_name VARCHAR(120) NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            `role` ENUM('admin','user','auditor') NOT NULL DEFAULT 'user',
            status ENUM('active','suspended','invited') NOT NULL DEFAULT 'active',
            must_change_password TINYINT(1) NOT NULL DEFAULT 0,
            created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
            updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
            UNIQUE KEY users_email_unique (email),
            UNIQUE KEY users_single_owner_unique (owner_guard),
            KEY users_created_idx (created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci",
        "CREATE TABLE IF NOT EXISTS sessions (
            id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
            user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
            token_hash BINARY(32) NOT NULL,
            created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
            expires_at DATETIME(6) NOT NULL,
            revoked_at DATETIME(6) NULL,
            UNIQUE KEY sessions_token_hash_unique (token_hash),
            KEY sessions_user_active_idx (user_id, revoked_at, expires_at),
            CONSTRAINT sessions_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci",
        "CREATE TABLE IF NOT EXISTS conversations (
            id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
            owner_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
            title VARCHAR(120) NOT NULL DEFAULT 'New conversation',
            created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
            updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
            KEY conversations_owner_updated_idx (owner_id, updated_at),
            CONSTRAINT conversations_owner_fk FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci",
        "CREATE TABLE IF NOT EXISTS messages (
            id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
            conversation_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
            sender_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
            `role` ENUM('user','assistant','system') NOT NULL,
            content TEXT NOT NULL,
            created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
            KEY messages_conversation_created_idx (conversation_id, created_at),
            CONSTRAINT messages_conversation_fk FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
            CONSTRAINT messages_sender_fk FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE SET NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci",
        "CREATE TABLE IF NOT EXISTS audit_events (
            id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
            actor_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
            action VARCHAR(120) NOT NULL,
            target_type VARCHAR(80) NOT NULL,
            target_id VARCHAR(80) NULL,
            outcome ENUM('allowed','denied') NOT NULL,
            created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
            KEY audit_events_created_idx (created_at),
            CONSTRAINT audit_actor_fk FOREIGN KEY (actor_id) REFERENCES users(id) ON DELETE SET NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci",
        "CREATE TABLE IF NOT EXISTS login_attempts (
            id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
            email_hash BINARY(32) NOT NULL,
            succeeded TINYINT(1) NOT NULL,
            attempted_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
            KEY login_attempts_email_time_idx (email_hash, attempted_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci"
    ];
    $ddl[] = "CREATE TABLE IF NOT EXISTS owner_identity (
        singleton_id TINYINT UNSIGNED NOT NULL PRIMARY KEY,
        user_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
        created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
        CONSTRAINT owner_identity_singleton_check CHECK (singleton_id=1),
        CONSTRAINT owner_identity_user_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci";
    foreach ($ddl as $statement) $pdo->exec($statement);

    // Owner identity is represented by one protected singleton row, not a trigger.
    // The runtime identity receives SELECT only; only the migration identity can insert it.

};
