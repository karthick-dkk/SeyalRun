# Seeds a disposable Postgres (sr-met-pg) with the three databases metrics-service reads and the
# v_metrics_* views exactly as the Alembic migrations define them (automation 004+006, terminal 002,
# inventory 004), with rows that exercise every panel: NULLs, unicode, ties, deleted templates,
# whole-second and fractional timestamps, runs on each of the last 8 days.
# Run inside the Python metrics-service container: SEED_HOST / SEED_PASSWORD come from the environment.
import asyncio, os, asyncpg

HOST, PW = os.environ["SEED_HOST"], os.environ["SEED_PASSWORD"]

async def conn(db):
    return await asyncpg.connect(host=HOST, user="postgres", password=PW, database=db, ssl=False)

async def main():
    c = await conn("postgres")
    for db in ("seyalrun_identity", "seyalrun_inventory", "seyalrun_terminal", "seyalrun_automation"):
        if not await c.fetchval("select 1 from pg_database where datname=$1", db):
            await c.execute(f'create database "{db}"')
    await c.close()

    c = await conn("seyalrun_inventory")
    await c.execute("""
    drop view if exists v_metrics_hosts, v_metrics_credentials, v_metrics_rotation_policies cascade;
    drop table if exists za_hosts, za_credentials, za_rotation_policies cascade;
    create table za_hosts (id varchar primary key, enabled boolean, is_reachable boolean);
    create table za_credentials (id varchar primary key, strength_score integer);
    create table za_rotation_policies (id serial primary key, enabled boolean, next_rotation_due timestamptz);
    insert into za_hosts values ('h1',true,true),('h2',true,false),('h3',false,false),('h4',true,true),('h5',false,true),('h6',true,true),('h7',true,null);
    insert into za_credentials values ('c1',0),('c2',1),('c3',2),('c4',3),('c5',null),('c6',5),('c7',1);
    insert into za_rotation_policies (enabled,next_rotation_due) values
      (true, now() - interval '2 days'),(true, now() + interval '2 days'),(true,null),(false, now() - interval '1 day'),(true, now() - interval '1 second');
    create view v_metrics_hosts as select id, enabled, is_reachable from za_hosts;
    create view v_metrics_credentials as select id, strength_score from za_credentials;
    create view v_metrics_rotation_policies as select enabled, next_rotation_due from za_rotation_policies;
    """)
    await c.close()

    c = await conn("seyalrun_terminal")
    await c.execute("""
    drop view if exists v_metrics_ssh_sessions, v_metrics_session_commands cascade;
    drop table if exists za_ssh_sessions, za_session_commands cascade;
    create table za_ssh_sessions (id varchar primary key, status varchar, started_at timestamptz, username varchar, host_name varchar);
    create table za_session_commands (id serial primary key, session_id varchar, command_text text, executed_at timestamptz, action varchar);
    """)
    # sessions: some on every one of the last 8 days, mixed statuses, NULL names
    stats = ["active", "closed", "error", "terminated", "closed"]
    for i in range(40):
        await c.execute(
            "insert into za_ssh_sessions values ($1,$2, now() - ($3::float8 * interval '1 hour') - ($4::float8 * interval '1 microsecond'), $5, $6)",
            f"s{i}", stats[i % 5] if i % 7 else "active", float(i * 4.7), float(i * 37 % 1000),
            None if i % 9 == 0 else f"user{i % 4}", None if i % 11 == 0 else f"host-é{i % 5}")
    await c.execute("insert into za_ssh_sessions values ('swhole','active', date_trunc('second', now()) - interval '10 minutes','whole','hwhole')")
    cmds = [("rm -rf /", "deny"), ("cat /etc/shadow é\U0001F600", "denied_by_default"), ("ls", "allow"),
            ("echo \"q\" \\ \n tab\t", "deny"), (None, "deny"), ("whoami", "denied_by_default")]
    for i in range(14):
        t, a = cmds[i % len(cmds)]
        await c.execute("insert into za_session_commands (session_id,command_text,executed_at,action) values ($1,$2, now() - ($3::float8 * interval '17 minute'), $4)",
                        f"s{i % 12}", t, float(i), a)
    await c.execute("""
    create view v_metrics_ssh_sessions as select id, status, started_at, username, host_name from za_ssh_sessions;
    create view v_metrics_session_commands as select session_id, command_text, executed_at, action from za_session_commands;
    """)
    await c.close()

    c = await conn("seyalrun_automation")
    await c.execute("""
    drop view if exists v_metrics_job_runs, v_metrics_job_templates, v_metrics_schedules cascade;
    drop table if exists za_job_runs, za_job_templates, za_schedules cascade;
    create table za_job_runs (id varchar primary key, status varchar, started_at timestamptz, triggered_by varchar, job_template_id varchar);
    create table za_job_templates (id varchar primary key, name varchar);
    create table za_schedules (id serial primary key, name varchar, next_run_at timestamptz, enabled boolean);
    insert into za_job_templates values ('t1','Patch é web'),('t2','Backup'),('t3','Rotate keys'),('t4',null),('t5','Reboot'),('t6','Cleanup'),('t7','Audit export');
    insert into za_schedules (name,next_run_at,enabled) values
      ('nightly', now() + interval '3 hours', true),('weekly', now() + interval '1 day', true),('nullrun', null, true),
      ('off', now() + interval '1 hour', false),('hourly', date_trunc('second', now()) + interval '1 hour', true),
      ('b', now() + interval '2 days', true),('c', now() + interval '3 days', true),('d', now() + interval '4 days', true);
    """)
    sts = ["success", "failed", "running", "error", "success", "success", "pending"]
    tbs = ["user:alice", "schedule:nightly", None, "user:bob", "api", "user:alice", "webhook"]
    tpl = ["t1", "t2", "t3", "t4", "t1", "gone", None, "t2", "t1", "t5", "t6"]
    for i in range(60):
        await c.execute(
            "insert into za_job_runs values ($1,$2, now() - ($3::float8 * interval '70 minute') - ($4::float8 * interval '1 microsecond'), $5, $6)",
            f"r{i:03d}", sts[i % 7], float(i), float(i * 91 % 1000000), tbs[(i // 2) % 7], tpl[i % len(tpl)])
    await c.execute("insert into za_job_runs values ('rwhole','success', date_trunc('second', now()) - interval '5 minutes','user:z','t7')")
    await c.execute("""
    create view v_metrics_job_runs as SELECT status, started_at, triggered_by, job_template_id, id FROM za_job_runs;
    create view v_metrics_job_templates as SELECT id, name FROM za_job_templates;
    create view v_metrics_schedules as SELECT name, next_run_at, enabled FROM za_schedules;
    """)
    await c.close()
    print("seeded")

asyncio.run(main())
