-- Existing deploys continue using the original agent routes unless explicitly opted in.
ALTER TABLE deploy_configs
    ADD COLUMN rust_build BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN rust_bin TEXT,
    ADD CONSTRAINT deploy_configs_rust_build_mode CHECK (
        (NOT rust_build AND rust_bin IS NULL) OR
        (rust_build AND atomic_deploy AND deploy_script = '' AND NOT script_as_root)
    );
