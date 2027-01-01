CREATE TABLE agent_registry_delegations (
    delegation_id VARCHAR(128) NOT NULL PRIMARY KEY,
    agent_id VARCHAR(128) NOT NULL,
    tenant_id VARCHAR(128) NOT NULL,
    enterprise_id VARCHAR(128) NOT NULL,
    delegation_mode VARCHAR(24) NOT NULL,
    actor_id VARCHAR(128) NULL,
    service_owner_id VARCHAR(128) NULL,
    status VARCHAR(24) NOT NULL,
    delegation_version BIGINT UNSIGNED NOT NULL,
    scope_set_version BIGINT UNSIGNED NOT NULL,
    policy_version BIGINT UNSIGNED NOT NULL,
    scopes_json JSON NOT NULL,
    purpose VARCHAR(256) NOT NULL,
    approval_reference VARCHAR(128) NULL,
    approved_by VARCHAR(128) NULL,
    valid_from DATETIME(6) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    revoked_at DATETIME(6) NULL,
    authority_updated_at DATETIME(6) NOT NULL,
    synced_at DATETIME(6) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY agent_registry_delegations_agent_status_idx (agent_id, status, expires_at),
    KEY agent_registry_delegations_tenant_idx (tenant_id, enterprise_id, status),
    CONSTRAINT agent_registry_delegations_mode_check CHECK (delegation_mode IN ('USER_DELEGATED', 'AGENT_SERVICE')),
    CONSTRAINT agent_registry_delegations_status_check CHECK (status IN ('PENDING_APPROVAL', 'ACTIVE', 'SUSPENDED', 'REVOKED', 'EXPIRED')),
    CONSTRAINT agent_registry_delegations_agent_fk FOREIGN KEY (agent_id) REFERENCES agent_registry_agents(agent_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE agent_registry_delegation_events (
    authority_jti VARCHAR(128) NOT NULL PRIMARY KEY,
    delegation_id VARCHAR(128) NOT NULL,
    event_type VARCHAR(24) NOT NULL,
    delegation_version BIGINT UNSIGNED NOT NULL,
    payload_json JSON NOT NULL,
    received_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY agent_registry_delegation_events_id_idx (delegation_id, delegation_version),
    CONSTRAINT agent_registry_delegation_events_fk FOREIGN KEY (delegation_id) REFERENCES agent_registry_delegations(delegation_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE agent_registry_issued_tokens (
    jti VARCHAR(128) NOT NULL PRIMARY KEY,
    delegation_id VARCHAR(128) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    issued_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    revoked_at DATETIME(6) NULL,
    KEY agent_registry_issued_tokens_delegation_idx (delegation_id, expires_at, revoked_at),
    CONSTRAINT agent_registry_issued_tokens_delegation_fk FOREIGN KEY (delegation_id) REFERENCES agent_registry_delegations(delegation_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
