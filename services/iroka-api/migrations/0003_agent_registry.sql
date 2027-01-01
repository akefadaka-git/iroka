CREATE TABLE agent_registry_agents (
    agent_id VARCHAR(128) NOT NULL PRIMARY KEY,
    display_name VARCHAR(120) NOT NULL,
    description VARCHAR(512) NOT NULL DEFAULT '',
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    policy_version BIGINT UNSIGNED NOT NULL DEFAULT 1,
    provider_execution_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    approval_reference VARCHAR(128) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    revoked_at DATETIME(6) NULL,
    retired_at DATETIME(6) NULL,
    CONSTRAINT agent_registry_status_check CHECK (
        status IN ('DRAFT', 'REGISTERED', 'PENDING_APPROVAL', 'ACTIVE', 'SUSPENDED', 'REVOKED', 'RETIRED')
    ),
    CONSTRAINT agent_registry_provider_disabled_check CHECK (provider_execution_enabled = FALSE)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE agent_registry_keys (
    kid VARCHAR(128) NOT NULL PRIMARY KEY,
    agent_id VARCHAR(128) NOT NULL,
    public_key BINARY(32) NOT NULL,
    key_state VARCHAR(16) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    retire_after DATETIME(6) NULL,
    revoked_at DATETIME(6) NULL,
    KEY agent_registry_keys_agent_state_idx (agent_id, key_state),
    CONSTRAINT agent_registry_keys_state_check CHECK (key_state IN ('ACTIVE', 'RETIRING', 'REVOKED')),
    CONSTRAINT agent_registry_keys_agent_fk FOREIGN KEY (agent_id) REFERENCES agent_registry_agents(agent_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE agent_registry_client_assertions (
    jti VARCHAR(128) NOT NULL PRIMARY KEY,
    expires_at DATETIME(6) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY agent_registry_assertions_expiry_idx (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE agent_registry_audit_events (
    id BINARY(16) NOT NULL PRIMARY KEY,
    agent_id VARCHAR(128) NOT NULL,
    actor_subject VARCHAR(128) NOT NULL,
    action VARCHAR(64) NOT NULL,
    details_json JSON NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY agent_registry_audit_agent_time_idx (agent_id, created_at),
    CONSTRAINT agent_registry_audit_agent_fk FOREIGN KEY (agent_id) REFERENCES agent_registry_agents(agent_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE agent_registry_outbox (
    id BINARY(16) NOT NULL PRIMARY KEY,
    aggregate_id VARCHAR(128) NOT NULL,
    event_type VARCHAR(96) NOT NULL,
    payload_json JSON NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    published_at DATETIME(6) NULL,
    KEY agent_registry_outbox_pending_idx (published_at, created_at),
    CONSTRAINT agent_registry_outbox_agent_fk FOREIGN KEY (aggregate_id) REFERENCES agent_registry_agents(agent_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

INSERT INTO agent_registry_agents
    (agent_id, display_name, description, status, policy_version, provider_execution_enabled)
VALUES
    ('iroka.agent.arna-ai', 'ARNA AI', 'ARNA enterprise agent identity managed by IROKA.', 'DRAFT', 1, FALSE)
ON DUPLICATE KEY UPDATE agent_id = agent_registry_agents.agent_id;
