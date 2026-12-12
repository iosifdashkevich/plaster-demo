/**
 * PostgreSQL-backed user and session stores for createAuthService().
 * Pass a configured pg Pool and the same keyed contact-hash service used by onboarding.
 */
export function createPostgresAuthStores({ pool, security }) {
  if (!pool?.query || typeof security?.contactHash !== "function") {
    throw new Error("AUTH_STORE_DEPENDENCIES_REQUIRED");
  }

  const users = {
    async findByEmailHash(identifierHash) {
      const result = await pool.query(
        `select u.user_id,u.password_hash,u.role,u.partner_id,u.company_id,u.active,u.token_version,u.login_hash,u.email_hash,u.email_verified_at,
          case when u.role='partner' then p.status when u.role='company' then co.status else 'active' end as status
         from users u left join partners p on p.partner_id=u.partner_id left join companies co on co.company_id=u.company_id
         where u.login_hash=$1 limit 1`,
        [identifierHash]
      );
      if (!result.rowCount) return null;
      const row = result.rows[0];
      return {
        userId: row.user_id, passwordHash: row.password_hash, role: row.role, loginHash: row.login_hash, emailHash: row.email_hash, emailVerifiedAt: row.email_verified_at,
        partnerId: row.partner_id, ...(row.company_id ? { companyId: row.company_id } : {}), active: row.active, tokenVersion: Number(row.token_version),
        status: row.status
      };
    },
    async getById(userId) {
      const result = await pool.query(
        `select u.user_id,u.password_hash,u.role,u.partner_id,u.company_id,u.active,u.token_version,u.login_hash,u.email_hash,u.email_verified_at,
          case when u.role='partner' then p.status when u.role='company' then co.status else 'active' end as status
         from users u left join partners p on p.partner_id=u.partner_id left join companies co on co.company_id=u.company_id
         where u.user_id=$1 limit 1`,
        [userId]
      );
      if (!result.rowCount) return null;
      const row = result.rows[0];
      return {
        userId: row.user_id, passwordHash: row.password_hash, role: row.role, loginHash: row.login_hash, emailHash: row.email_hash, emailVerifiedAt: row.email_verified_at,
        partnerId: row.partner_id, companyId: row.company_id, active: row.active, tokenVersion: Number(row.token_version),
        status: row.status
      };
    }
  };

  const sessions = {
    async create(record) {
      await pool.query(
        `insert into auth_sessions(session_hash,user_id,created_at,expires_at,revoked_at,token_version)
         values ($1,$2,$3,$4,null,$5)`,
        [record.sessionHash,record.userId,record.createdAt,record.expiresAt,record.tokenVersion]
      );
      return true;
    },
    async getByHash(sessionHash) {
      const result = await pool.query(
        `select session_hash,user_id,created_at,expires_at,revoked_at,token_version
         from auth_sessions where session_hash=$1 limit 1`,
        [sessionHash]
      );
      if (!result.rowCount) return null;
      const row = result.rows[0];
      return {
        sessionHash: row.session_hash, userId: row.user_id, createdAt: row.created_at,
        expiresAt: row.expires_at, revoked: row.revoked_at !== null,
        tokenVersion: Number(row.token_version)
      };
    },
    async revoke(sessionHash) {
      const result = await pool.query(
        `update auth_sessions set revoked_at=now()
         where session_hash=$1 and revoked_at is null returning session_hash`,
        [sessionHash]
      );
      return result.rowCount > 0;
    }
  };

  return { users, sessions };
}
