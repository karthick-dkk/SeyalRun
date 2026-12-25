//! app/seed.py: idempotent seed of the superadmin account (`identity-service --seed`).
//! The default password is public knowledge, so the account is forced to rotate it at first login.

use crate::{security, util, S};

pub const DEFAULT_SEED_PASSWORD: &str = "seyalrun";

pub async fn run(s: &S) -> i32 {
    let name = &s.cfg.seed_admin_username;
    let existing: Option<String> = match sqlx::query_scalar("SELECT id FROM za_users WHERE username = $1")
        .bind(name)
        .fetch_optional(&s.db)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("seed: database error: {e}");
            return 1;
        }
    };
    if existing.is_some() {
        println!("seed: user '{name}' already exists \u{2014} skipping");
        return 0;
    }
    let role: Option<String> = match sqlx::query_scalar("SELECT id FROM za_roles WHERE name = 'superadmin'")
        .fetch_optional(&s.db)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("seed: database error: {e}");
            return 1;
        }
    };
    let Some(role) = role else {
        eprintln!("RuntimeError: za_roles.superadmin not found \u{2014} run schema import / migrations first");
        return 1;
    };
    let id = util::new_id();
    let hash = security::hash_password(DEFAULT_SEED_PASSWORD).await;
    let r = async {
        let mut tx = s.db.begin().await?;
        sqlx::query(
            "INSERT INTO za_users (id, username, display_name, email, role_id, password_hash, must_change_password, is_active, totp_secret, totp_enabled, setup_completed, allowed_ips, ip_restriction_enabled, single_session_enabled, is_service_account, account_type, created_at, updated_at) \
             VALUES ($1,$2,'SeyalRun Administrator','',$3,$4,true,true,'',false,false,'[]'::text::json,false,false,false,'human',now(),now())",
        )
        .bind(&id)
        .bind(name)
        .bind(&role)
        .bind(&hash)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO za_user_roles (user_id, role_id) VALUES ($1, $2)")
            .bind(&id)
            .bind(&role)
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }
    .await;
    if let Err(e) = r {
        eprintln!("seed: database error: {e}");
        return 1;
    }
    println!("seed: created superadmin user '{name}'");
    println!(
        "seed: default password is '{DEFAULT_SEED_PASSWORD}' \u{2014} a new password is REQUIRED at first login before anything else works"
    );
    0
}
