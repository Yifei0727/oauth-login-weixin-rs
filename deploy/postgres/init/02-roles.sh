#!/bin/sh
set -eu

AUTH_PW_FILE="/run/secrets/postgres_auth_password"
ADMIN_PW_FILE="/run/secrets/postgres_admin_password"

if [ ! -f "$AUTH_PW_FILE" ] || [ ! -f "$ADMIN_PW_FILE" ]; then
    echo "Missing postgres role secret files ($AUTH_PW_FILE or $ADMIN_PW_FILE)" >&2
    exit 1
fi

AUTH_PW=$(tr -d '\r\n' < "$AUTH_PW_FILE")
ADMIN_PW=$(tr -d '\r\n' < "$ADMIN_PW_FILE")

if [ -z "$AUTH_PW" ] || [ -z "$ADMIN_PW" ]; then
    echo "Postgres role passwords must not be empty" >&2
    exit 1
fi

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v auth_pw="$AUTH_PW" \
    -v admin_pw="$ADMIN_PW" <<'EOSQL'
SELECT format(
    'CREATE ROLE weixin_auth_ro WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT',
    :'auth_pw'
) WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'weixin_auth_ro')
\gexec

SELECT format(
    'CREATE ROLE weixin_admin_rw WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT',
    :'admin_pw'
) WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'weixin_admin_rw')
\gexec

REVOKE ALL ON DATABASE weixin_oauth FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

-- Runtime read-only account for weixin-auth
GRANT CONNECT ON DATABASE weixin_oauth TO weixin_auth_ro;
GRANT USAGE ON SCHEMA public TO weixin_auth_ro;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM weixin_auth_ro;
GRANT SELECT ON TABLE system_config, clients, client_secrets, config_state TO weixin_auth_ro;
GRANT SELECT, INSERT, UPDATE ON TABLE auth_instances TO weixin_auth_ro;

-- Runtime read/write account for weixin-admin (audit_log is append-only)
GRANT CONNECT ON DATABASE weixin_oauth TO weixin_admin_rw;
GRANT USAGE ON SCHEMA public TO weixin_admin_rw;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM weixin_admin_rw;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE clients, client_secrets, admin_users, admin_sessions TO weixin_admin_rw;
GRANT SELECT, UPDATE ON TABLE system_config, config_state TO weixin_admin_rw;
GRANT SELECT, INSERT ON TABLE audit_log TO weixin_admin_rw;
GRANT USAGE, SELECT ON SEQUENCE audit_log_seq_seq TO weixin_admin_rw;
GRANT SELECT ON TABLE auth_instances TO weixin_admin_rw;
EOSQL
