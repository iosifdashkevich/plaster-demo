import test from "node:test";
import assert from "node:assert/strict";
import { activatePartnerInvitation } from "./partner-onboarding.js";

test("activation creates user and partner in FK-safe order, consumes invite and audits", async () => {
  const queries=[];
  const client={query:async(sql,args=[])=>{queries.push({sql,args});if(sql.startsWith("select user_id from users where login_hash"))return {rowCount:0,rows:[]};if(sql.startsWith("select i.invitation_id"))return {rowCount:1,rows:[{invitation_id:"inv-1",application_id:"app-1",contact_hash:"hash-contact",expires_at:"2026-12-10T00:00:00Z",consumed_at:null,name_cipher:"enc-name",contact_cipher:"enc-contact",email_hash:"hash-email",email_cipher:"enc-email",city:"Екатеринбург",role:"designer",company_cipher:null}]};return {rowCount:1,rows:[]};}};
  const security={decrypt:value=>"decrypted:"+value};
  const result=await activatePartnerInvitation(client,{tokenHash:"token-hash",passwordHash:"scrypt$hash",activatedAt:"2026-12-08T00:00:00Z",security});
  const userInsert=queries.find(x=>x.sql.startsWith("insert into users"));
  const partnerInsert=queries.find(x=>x.sql.startsWith("insert into partners"));
  const userUpdate=queries.find(x=>x.sql.startsWith("update users set partner_id"));
  assert.ok(userInsert&&partnerInsert&&userUpdate);
  assert.match(userInsert.sql,/login_hash,login_cipher,email_hash,email_cipher/);
  assert.ok(userInsert.sql.includes("values ($1,$2,$3,$2,$3,$4,$5,null,true,0,$6)"),"partner email is the sole login and recovery identity; phone remains in the partner contact record");
  assert.equal(userInsert.args[1],"hash-email");
  assert.equal(userInsert.args[2],"enc-email");
  assert.equal(userInsert.args[3],"scrypt$hash");
  assert.equal(userInsert.args[4],"partner");
  assert.equal(userInsert.args[5],"2026-12-08T00:00:00Z");
  assert.ok(queries.indexOf(userInsert)<queries.indexOf(partnerInsert));
  assert.ok(queries.indexOf(partnerInsert)<queries.indexOf(userUpdate));
  assert.ok(queries.some(x=>x.sql.startsWith("update partner_invitations set consumed_at")));
  assert.ok(queries.some(x=>x.sql.startsWith("insert into audit_log")));
  assert.equal(result.contact,"decrypted:enc-contact");
  assert.equal(result.email,"decrypted:enc-email");
  assert.match(result.referralCode,/^PL-[A-F0-9]{16}$/);
});

test("expired or consumed invitation cannot activate", async () => {
  const client={query:async()=>({rowCount:1,rows:[{invitation_id:"i",expires_at:"2026-12-07T00:00:00Z",consumed_at:null}]})};
  const result=await activatePartnerInvitation(client,{tokenHash:"h",passwordHash:"p",activatedAt:"2026-12-08T00:00:00Z",security:{decrypt:x=>x}});
  assert.deepEqual(result,{invalid:true});
});
