import crypto from "node:crypto";
import { createPartnerInvitation } from "./partner-invitations.js";

export async function issuePartnerInvitation(client, application, { security, reviewerSubject, reviewedAt }) {
  const invitation = createPartnerInvitation(security, new Date(reviewedAt).getTime());
  await client.query("insert into partner_invitations(application_id,token_hash,contact_hash,expires_at,created_by,created_at) values ($1,$2,$3,$4,$5,$6)", [application.application_id,invitation.tokenHash,application.contact_hash,invitation.expiresAt,reviewerSubject,reviewedAt]);
  return { token: invitation.token, expiresAt: invitation.expiresAt, contact: security.decrypt(application.contact_cipher), partnerName: security.decrypt(application.name_cipher) };
}

export async function activatePartnerInvitation(client, { tokenHash, passwordHash, activatedAt, security }) {
  const selected = await client.query("select i.invitation_id,i.application_id,i.contact_hash,i.expires_at,i.consumed_at,a.name_cipher,a.contact_cipher,a.email_hash,a.email_cipher,a.city,a.role,a.company_cipher from partner_invitations i join partner_applications a on a.application_id=i.application_id where i.token_hash=$1 for update of i", [tokenHash]);
  if (!selected.rowCount) return { invalid: true };
  const invitation = selected.rows[0];
  if (invitation.consumed_at || new Date(invitation.expires_at).getTime() <= new Date(activatedAt).getTime() || !invitation.email_hash || !invitation.email_cipher) return { invalid: true };
  if (invitation.email_hash) {
    await client.query("select pg_advisory_xact_lock(hashtextextended($1, 0))", [invitation.email_hash]);
    const existingEmail = await client.query("select user_id from users where login_hash=$1 or email_hash=$1 or pending_email_hash=$1 limit 1", [invitation.email_hash]);
    if (existingEmail.rowCount) return { emailConflict: true };
  }
  const userId = crypto.randomUUID();
  const partnerId = crypto.randomUUID();
  const referralCode = "PL-" + crypto.randomBytes(8).toString("hex").toUpperCase();
  // The users.partner_id FK points back to partners. Insert user with NULL partner_id,
  // create the partner row, then connect both sides within this transaction.
  await client.query("insert into users(user_id,login_hash,login_cipher,email_hash,email_cipher,password_hash,role,partner_id,active,token_version,created_at) values ($1,$2,$3,$2,$3,$4,$5,null,true,0,$6)", [userId,invitation.email_hash,invitation.email_cipher,passwordHash,"partner",activatedAt]);
  await client.query("insert into partners(partner_id,user_id,name_cipher,contact_cipher,contact_hash,city,role,company_cipher,status,referral_code,created_at,updated_at) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)", [partnerId,userId,invitation.name_cipher,invitation.contact_cipher,invitation.contact_hash,invitation.city,invitation.role,invitation.company_cipher,"active",referralCode,activatedAt]);
  await client.query("update users set partner_id=$1 where user_id=$2", [partnerId,userId]);
  await client.query("update partner_invitations set consumed_at=$1 where invitation_id=$2", [activatedAt,invitation.invitation_id]);
  await client.query("insert into audit_log(actor_subject,action,entity_type,entity_id,details) values ($1,$2,$3,$4,$5::jsonb)", [userId,"partner.account_activated","partner",partnerId,JSON.stringify({ applicationId: invitation.application_id })]);
  return { userId, partnerId, referralCode, email: security.decrypt(invitation.email_cipher), contact: security.decrypt(invitation.contact_cipher) };
}
