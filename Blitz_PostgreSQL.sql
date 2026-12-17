-- PostgreSQL health report inspired by sp_Blitz 7.91 (2019).
-- Run in each database to inspect its objects: psql -X -d mydb -f Blitz_PostgreSQL.sql
-- PostgreSQL 13+. Reads catalog/statistics and writes only a session temp table.
-- Requires TEMP on the database; pg_monitor improves visibility into other sessions.
-- The function reports server-wide checks and objects in the connected database.
-- SQL Server-only features (DBCC, Agent, Windows services/registry, tempdb,
-- SQL Server plans, linked servers, etc.) have no direct PostgreSQL equivalent.
-- QueryPlan columns remain NULL: PostgreSQL does not retain execution plans in
-- pg_stat_statements. Its query text/statistics are checked when requested.
-- CheckID values are local to this port; they are not SQL Server sp_Blitz IDs.
-- Original sp_Blitz license: MIT, copyright (c) 2019 Brent Ozar Unlimited.
-- https://github.com/BrentOzarULTD/SQL-Server-First-Responder-Kit/

CREATE OR REPLACE FUNCTION public.blitz_postgresql(
    check_user_database_objects boolean DEFAULT true,
    check_procedure_cache boolean DEFAULT false,
    check_server_info boolean DEFAULT true,
    ignore_priorities_below integer DEFAULT NULL,
    ignore_priorities_above integer DEFAULT NULL
)
RETURNS TABLE (
    "Priority" integer,
    "FindingsGroup" text,
    "Finding" text,
    "DatabaseName" text,
    "URL" text,
    "Details" text,
    "QueryPlan" text,
    "QueryPlanFiltered" text,
    "CheckID" integer
)
LANGUAGE plpgsql VOLATILE AS $blitz$
DECLARE
    v_seconds double precision;
    v_conn_limit integer;
    v_conn_count integer;
    v_stats_since timestamptz;
    v_pgss regclass;
BEGIN
    CREATE TEMP TABLE IF NOT EXISTS pg_temp.blitz_results (
        priority integer, findings_group text, finding text, database_name text,
        url text, details text, query_plan text, query_plan_filtered text, check_id integer
    ) ON COMMIT DROP;
    TRUNCATE pg_temp.blitz_results;

    -- Server-level checks. Information rows use priority 250, matching the
    -- informational end of the original report's 0..255 priority scale.
    IF check_server_info THEN
        INSERT INTO pg_temp.blitz_results
        SELECT 250, 'Server Info', 'PostgreSQL Version', NULL,
               'https://www.postgresql.org/support/versioning/', version(), NULL, NULL, 1;

        v_seconds := extract(epoch FROM clock_timestamp() - pg_postmaster_start_time());
        INSERT INTO pg_temp.blitz_results
        SELECT 250, 'Server Info', 'Server Uptime', NULL, NULL,
               format('Postmaster started %s; uptime %s days.',
                      pg_postmaster_start_time(), round((v_seconds / 86400)::numeric, 1)), NULL, NULL, 2;

        SELECT setting::integer INTO v_conn_limit FROM pg_settings WHERE name = 'max_connections';
        SELECT count(*) INTO v_conn_count FROM pg_stat_activity;
        INSERT INTO pg_temp.blitz_results
        SELECT 50, 'Performance', 'Connection Limit Approaching', NULL,
               'https://www.postgresql.org/docs/current/runtime-config-connection.html',
               format('%s of %s connections are in use.', v_conn_count, v_conn_limit), NULL, NULL, 3
        WHERE v_conn_count >= v_conn_limit * 0.8;

        INSERT INTO pg_temp.blitz_results
        SELECT 250, 'Server Info', 'Connection Usage', NULL, NULL,
               format('%s of %s connections are in use.', v_conn_count, v_conn_limit), NULL, NULL, 4;

        INSERT INTO pg_temp.blitz_results
        SELECT 50, 'Performance', 'Long Running Transaction', datname,
               'https://www.postgresql.org/docs/current/monitoring-stats.html',
               format('PID %s, user %s, transaction age %s, state %s.', pid, usename,
                      date_trunc('second', clock_timestamp() - xact_start), state), NULL, NULL, 5
        FROM pg_stat_activity
        WHERE xact_start IS NOT NULL AND pid <> pg_backend_pid()
          AND clock_timestamp() - xact_start > interval '1 hour';

        INSERT INTO pg_temp.blitz_results
        SELECT 50, 'Performance', 'Idle in Transaction', datname,
               'https://www.postgresql.org/docs/current/runtime-config-client.html',
               format('PID %s, user %s, idle for %s.', pid, usename,
                      date_trunc('second', clock_timestamp() - state_change)), NULL, NULL, 6
        FROM pg_stat_activity
        WHERE state = 'idle in transaction' AND pid <> pg_backend_pid()
          AND clock_timestamp() - state_change > interval '5 minutes';

        INSERT INTO pg_temp.blitz_results
        SELECT 40, 'Performance', 'Blocked Session', a.datname,
               'https://www.postgresql.org/docs/current/explicit-locking.html',
               format('PID %s is waiting for PID(s) %s; wait event %s.',
                      a.pid, array_to_string(pg_blocking_pids(a.pid), ', '),
                      coalesce(a.wait_event, '(unknown)')), NULL, NULL, 7
        FROM pg_stat_activity a WHERE cardinality(pg_blocking_pids(a.pid)) > 0;

        INSERT INTO pg_temp.blitz_results
        SELECT 70, 'Performance', 'Deadlocks Recorded', datname,
               'https://www.postgresql.org/docs/current/monitoring-stats.html',
               format('%s deadlocks since %s.', deadlocks, coalesce(stats_reset::text, 'statistics reset unknown')),
               NULL, NULL, 8
        FROM pg_stat_database WHERE deadlocks > 0 AND datname IS NOT NULL;

        INSERT INTO pg_temp.blitz_results
        SELECT 100, 'Performance', 'High Transaction Rollback Rate', datname,
               'https://www.postgresql.org/docs/current/monitoring-stats.html',
               format('%s rollbacks of %s completed transactions (%s%%).',
                      xact_rollback, xact_commit + xact_rollback,
                      round(100.0 * xact_rollback / nullif(xact_commit + xact_rollback, 0), 1)), NULL, NULL, 9
        FROM pg_stat_database
        WHERE datname IS NOT NULL AND xact_commit + xact_rollback >= 1000
          AND xact_rollback::numeric / nullif(xact_commit + xact_rollback, 0) >= 0.1;

        INSERT INTO pg_temp.blitz_results
        SELECT 100, 'Performance', 'Low Buffer Cache Hit Rate', datname,
               'https://www.postgresql.org/docs/current/monitoring-stats.html',
               format('Buffer cache hit rate %s%% across %s block reads.',
                      round(100.0 * blks_hit / nullif(blks_hit + blks_read, 0), 1), blks_read), NULL, NULL, 10
        FROM pg_stat_database
        WHERE datname IS NOT NULL AND blks_hit + blks_read >= 100000
          AND blks_hit::numeric / nullif(blks_hit + blks_read, 0) < 0.95;

        INSERT INTO pg_temp.blitz_results
        SELECT 100, 'Reliability', 'Archiver Failures', NULL,
               'https://www.postgresql.org/docs/current/monitoring-stats.html',
               format('%s failed archive attempts since %s; last failed WAL file %s at %s.',
                      failed_count, coalesce(stats_reset::text, 'unknown'),
                      coalesce(last_failed_wal, '(unknown)'),
                      coalesce(last_failed_time::text, '(unknown)')), NULL, NULL, 11
        FROM pg_stat_archiver WHERE failed_count > 0;

        INSERT INTO pg_temp.blitz_results
        SELECT 50, 'Reliability', 'Inactive Replication Slot', NULL,
               'https://www.postgresql.org/docs/current/view-pg-replication-slots.html',
               format('Slot %I (%s) is inactive; retained WAL can fill the volume.', slot_name, slot_type),
               NULL, NULL, 12
        FROM pg_replication_slots WHERE NOT active AND restart_lsn IS NOT NULL;

        INSERT INTO pg_temp.blitz_results
        SELECT 100, 'Reliability', 'Replication Lag', NULL,
               'https://www.postgresql.org/docs/current/monitoring-stats.html',
               format('Replica %s (%s) replay lag %s.', application_name, client_addr,
                      date_trunc('second', replay_lag)), NULL, NULL, 13
        FROM pg_stat_replication WHERE replay_lag > interval '5 minutes';

        INSERT INTO pg_temp.blitz_results
        SELECT 50, 'Reliability', 'Autovacuum Disabled', NULL,
               'https://www.postgresql.org/docs/current/runtime-config-autovacuum.html',
               'autovacuum is off; dead tuples and transaction ID age can grow unchecked.',
               NULL, NULL, 14
        WHERE current_setting('autovacuum') = 'off';

        INSERT INTO pg_temp.blitz_results
        SELECT 50, 'Reliability', 'Transaction ID Wraparound Risk', datname,
               'https://www.postgresql.org/docs/current/routine-vacuuming.html',
               format('Oldest database transaction ID age: %s.', age(datfrozenxid)), NULL, NULL, 15
        FROM pg_database WHERE datallowconn
          AND age(datfrozenxid) >= current_setting('autovacuum_freeze_max_age')::integer * 0.8;

        INSERT INTO pg_temp.blitz_results
        SELECT 150, 'Security', 'Superuser Role', NULL,
               'https://www.postgresql.org/docs/current/role-attributes.html',
               format('Role %I has SUPERUSER.', rolname), NULL, NULL, 16
        FROM pg_roles WHERE rolsuper AND rolcanlogin AND rolname <> current_user;
    END IF;

    IF check_user_database_objects THEN
        INSERT INTO pg_temp.blitz_results
        SELECT 20, 'Reliability', 'Invalid Index', current_database(),
               'https://www.postgresql.org/docs/current/catalog-pg-index.html',
               format('Index %I.%I on %I is invalid or not ready.', ns.nspname, idx.relname, tbl.relname),
               NULL, NULL, 101
        FROM pg_index i JOIN pg_class idx ON idx.oid = i.indexrelid
        JOIN pg_class tbl ON tbl.oid = i.indrelid
        JOIN pg_namespace ns ON ns.oid = idx.relnamespace
        WHERE NOT i.indisvalid OR NOT i.indisready;

        INSERT INTO pg_temp.blitz_results
        SELECT 100, 'Performance', 'Table with Many Dead Tuples', current_database(),
               'https://www.postgresql.org/docs/current/routine-vacuuming.html',
               format('%I.%I has approximately %s dead tuples of %s live tuples; last autovacuum %s.',
                      schemaname, relname, n_dead_tup, n_live_tup,
                      coalesce(last_autovacuum::text, 'never recorded')), NULL, NULL, 102
        FROM pg_stat_user_tables
        WHERE n_dead_tup > 10000 AND n_dead_tup > n_live_tup * 0.2;

        INSERT INTO pg_temp.blitz_results
        SELECT 100, 'Performance', 'Statistics May Be Stale', current_database(),
               'https://www.postgresql.org/docs/current/sql-analyze.html',
               format('%I.%I has %s modifications since ANALYZE; estimated live rows %s; last autoanalyze %s.',
                      schemaname, relname, n_mod_since_analyze, n_live_tup,
                      coalesce(last_autoanalyze::text, 'never recorded')), NULL, NULL, 103
        FROM pg_stat_user_tables
        WHERE n_mod_since_analyze > 10000 AND n_mod_since_analyze > n_live_tup * 0.2;

        INSERT INTO pg_temp.blitz_results
        SELECT 150, 'Performance', 'Large Table with Sequential Scans', current_database(),
               'https://www.postgresql.org/docs/current/monitoring-stats.html',
               format('%I.%I has %s sequential scans and %s index scans; estimated %s rows.',
                      s.schemaname, s.relname, s.seq_scan, coalesce(s.idx_scan, 0), s.n_live_tup),
               NULL, NULL, 104
        FROM pg_stat_user_tables s JOIN pg_class c ON c.oid = s.relid
        WHERE s.n_live_tup > 100000 AND s.seq_scan > 1000
          AND s.seq_scan > coalesce(s.idx_scan, 0) * 10
          AND c.relkind IN ('r', 'p');

        INSERT INTO pg_temp.blitz_results
        SELECT 200, 'Performance', 'Potentially Unused Index', current_database(),
               'https://www.postgresql.org/docs/current/monitoring-stats.html',
               format('%I.%I on %I: %s scans; size %s. Check stats reset and constraints before removal.',
                      s.schemaname, s.indexrelname, s.relname, s.idx_scan,
                      pg_size_pretty(pg_relation_size(s.indexrelid))), NULL, NULL, 105
        FROM pg_stat_user_indexes s JOIN pg_index i ON i.indexrelid = s.indexrelid
        JOIN pg_stat_user_tables t ON t.relid = s.relid
        WHERE s.idx_scan = 0 AND NOT i.indisunique AND NOT i.indisprimary
          AND pg_relation_size(s.indexrelid) > 100 * 1024 * 1024
          AND t.seq_scan + coalesce(t.idx_scan, 0) > 1000;

        INSERT INTO pg_temp.blitz_results
        SELECT 150, 'Reliability', 'Unlogged Table', current_database(),
               'https://www.postgresql.org/docs/current/sql-createtable.html',
               format('%I.%I is UNLOGGED; data is not crash-safe or replicated.', n.nspname, c.relname),
               NULL, NULL, 106
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relpersistence = 'u' AND c.relkind = 'r'
          AND n.nspname NOT IN ('pg_catalog', 'information_schema');

        INSERT INTO pg_temp.blitz_results
        SELECT 150, 'Security', 'PUBLIC Can Create in Schema', current_database(),
               'https://www.postgresql.org/docs/current/ddl-schemas.html',
               format('All roles can CREATE in schema %I.', nspname), NULL, NULL, 107
        FROM pg_namespace n
        WHERE nspname !~ '^pg_' AND nspname <> 'information_schema'
          AND EXISTS (SELECT 1 FROM aclexplode(coalesce(n.nspacl,
                       acldefault('n', n.nspowner))) a
                      WHERE a.grantee = 0 AND a.privilege_type = 'CREATE');

        INSERT INTO pg_temp.blitz_results
        SELECT 250, 'Server Info', 'Database Size', current_database(), NULL,
               format('%s occupies %s.', current_database(), pg_size_pretty(pg_database_size(current_database()))),
               NULL, NULL, 108
        WHERE check_server_info;

        INSERT INTO pg_temp.blitz_results
        SELECT 150, 'Reliability', 'Large Table without Primary Key', current_database(),
               'https://www.postgresql.org/docs/current/ddl-constraints.html',
               format('%I.%I has approximately %s rows and no primary key.',
                      n.nspname, c.relname, c.reltuples::bigint), NULL, NULL, 109
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind = 'r' AND c.reltuples >= 100000
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND NOT EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.oid AND i.indisprimary);

        INSERT INTO pg_temp.blitz_results
        SELECT 100, 'Reliability', 'Disabled User Trigger', current_database(),
               'https://www.postgresql.org/docs/current/sql-altertable.html',
               format('Trigger %I on %I.%I is disabled.', t.tgname, n.nspname, c.relname),
               NULL, NULL, 110
        FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE NOT t.tgisinternal AND t.tgenabled = 'D';

        INSERT INTO pg_temp.blitz_results
        SELECT 100, 'Reliability', 'High Table Transaction ID Age', current_database(),
               'https://www.postgresql.org/docs/current/routine-vacuuming.html',
               format('Table %I.%I has relfrozenxid age %s.', n.nspname, c.relname,
                      age(c.relfrozenxid)), NULL, NULL, 111
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r', 'm') AND c.relpersistence <> 't'
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND age(c.relfrozenxid) >= current_setting('autovacuum_freeze_max_age')::integer * 0.8;
    END IF;

    IF check_procedure_cache THEN
        SELECT to_regclass(format('%I.pg_stat_statements', n.nspname)) INTO v_pgss
        FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
        WHERE e.extname = 'pg_stat_statements';
        IF v_pgss IS NULL THEN
            INSERT INTO pg_temp.blitz_results VALUES
            (200, 'Performance', 'Query Statistics Unavailable', current_database(),
             'https://www.postgresql.org/docs/current/pgstatstatements.html',
             'Install and enable pg_stat_statements to analyze cached query statistics.', NULL, NULL, 201);
        ELSE
            -- to_jsonb accommodates column renames between pg_stat_statements versions.
            EXECUTE format($q$
                INSERT INTO pg_temp.blitz_results
                SELECT 150, 'Performance', 'High Total Query Time', current_database(),
                       'https://www.postgresql.org/docs/current/pgstatstatements.html',
                       format('Query ID %%s: %%s calls, %%s ms total execution time. SQL: %%s',
                              x->>'queryid', x->>'calls',
                              coalesce(x->>'total_exec_time', x->>'total_time'),
                              left(x->>'query', 300)),
                       NULL, NULL, 202
                FROM (SELECT to_jsonb(s) AS x FROM %s s) q
                WHERE coalesce((x->>'calls')::bigint, 0) >= 10
                  AND coalesce((x->>'total_exec_time')::numeric,
                               (x->>'total_time')::numeric, 0) >= 60000
                ORDER BY coalesce((x->>'total_exec_time')::numeric,
                                  (x->>'total_time')::numeric, 0) DESC
                LIMIT 20$q$, v_pgss);
        END IF;
    END IF;

    RETURN QUERY
    SELECT r.priority, r.findings_group, r.finding, r.database_name,
           r.url, r.details, r.query_plan, r.query_plan_filtered, r.check_id
    FROM pg_temp.blitz_results r
    WHERE (ignore_priorities_below IS NULL OR r.priority >= ignore_priorities_below)
      AND (ignore_priorities_above IS NULL OR r.priority <= ignore_priorities_above)
    ORDER BY r.priority, r.findings_group, r.finding, r.database_name, r.details;
END;
$blitz$;

-- Scalar output modes from the original procedure. TABLE remains the main
-- set-returning function because PostgreSQL functions have a fixed row type.
CREATE OR REPLACE FUNCTION public.blitz_postgresql_output(output_type text)
RETURNS TABLE ("Result" text)
LANGUAGE plpgsql AS $output$
DECLARE
    mode text := upper(output_type);
BEGIN
    IF mode = 'NONE' THEN
        RETURN;
    ELSIF mode = 'SCHEMA' THEN
        RETURN QUERY SELECT '[Priority] INTEGER, [FindingsGroup] TEXT, [Finding] TEXT, [DatabaseName] TEXT, [URL] TEXT, [Details] TEXT, [QueryPlan] TEXT, [QueryPlanFiltered] TEXT, [CheckID] INTEGER'::text;
    ELSIF mode = 'COUNT' THEN
        RETURN QUERY SELECT count(*)::text FROM public.blitz_postgresql();
    ELSIF mode = 'MARKDOWN' THEN
        RETURN QUERY
        SELECT string_agg(format('- **Priority %s: %s**: %s %s - %s',
                                 "Priority", "FindingsGroup", "Finding",
                                 coalesce("DatabaseName", ''), coalesce("Details", '')),
                          E'\n' ORDER BY "Priority", "FindingsGroup", "Finding",
                                        "DatabaseName", "Details")
        FROM public.blitz_postgresql()
        WHERE "Priority" BETWEEN 1 AND 254 AND "FindingsGroup" <> 'Security';
    ELSIF mode IN ('CSV', 'RSV') THEN
        RETURN QUERY
        SELECT concat_ws(CASE WHEN mode = 'CSV' THEN ',' ELSE chr(31) END,
                         "Priority"::text, "CheckID"::text,
                         coalesce("FindingsGroup", '(N/A)'), coalesce("Finding", '(N/A)'),
                         coalesce("DatabaseName", '(N/A)'), coalesce("URL", '(N/A)'),
                         coalesce("Details", '(N/A)'))
        FROM public.blitz_postgresql()
        ORDER BY "Priority", "FindingsGroup", "Finding", "DatabaseName", "Details";
    ELSIF mode = 'XML' THEN
        RETURN QUERY
        SELECT xmlelement(name "sp_Blitz_Output",
                   xmlagg(xmlelement(name "Result",
                       xmlforest("Priority" AS "Priority", "FindingsGroup" AS "FindingsGroup",
                                 "Finding" AS "Finding", "DatabaseName" AS "DatabaseName",
                                 "URL" AS "URL", "Details" AS "Details",
                                 "QueryPlanFiltered" AS "QueryPlanFiltered", "CheckID" AS "CheckID"))
                       ORDER BY "Priority", "FindingsGroup", "Finding", "DatabaseName", "Details"))::text
        FROM public.blitz_postgresql();
    ELSE
        RAISE EXCEPTION 'Unsupported output type: %', output_type
            USING HINT = 'Use TABLE via blitz_postgresql(), or COUNT, MARKDOWN, CSV, RSV, XML, SCHEMA, NONE via blitz_postgresql_output().';
    END IF;
END;
$output$;

-- Default TABLE output, in the original column order:
SELECT * FROM public.blitz_postgresql();

-- Other modes, run instead of the last SELECT when needed:
-- SELECT * FROM public.blitz_postgresql_output('COUNT');
-- SELECT * FROM public.blitz_postgresql_output('MARKDOWN');
-- SELECT * FROM public.blitz_postgresql_output('CSV');
-- SELECT * FROM public.blitz_postgresql_output('RSV');
-- SELECT * FROM public.blitz_postgresql_output('XML');
-- SELECT * FROM public.blitz_postgresql_output('SCHEMA');
-- SELECT * FROM public.blitz_postgresql_output('NONE');
-- Optional: SELECT * FROM public.blitz_postgresql(check_procedure_cache => true);
