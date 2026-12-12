-- Link partner source material to the company when its lead is assigned.
-- Existing partner uploads made before assignment become visible to that assigned company only.
begin;

alter table document_audit_events drop constraint if exists document_audit_events_action_check;
alter table document_audit_events add constraint document_audit_events_action_check check (action in (
  'document.created','upload.intent_created','upload.completed','upload.failed',
  'scan.completed','scan.skipped','review.approved','review.rejected','document.published',
  'document.soft_deleted','access.granted','document.auto_released','document.auto_rejected',
  'document.access_blocked','document.access_unblocked','document.quarantine_cleaned',
  'document.assigned_company_linked'
));

create or replace function protect_document_identity()
returns trigger
language plpgsql
as $document_identity$
declare
  assigned_company_id uuid;
begin
  if row(new.lead_id,new.partner_id,new.category,new.audience,new.title,new.created_by,new.created_at)
     is distinct from
     row(old.lead_id,old.partner_id,old.category,old.audience,old.title,old.created_by,old.created_at) then
    raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
  end if;

  if new.company_id is distinct from old.company_id then
    if old.company_id is not null
       or new.company_id is null
       or old.category <> 'partner_source_material'
       or old.audience <> 'assigned_parties_and_admin'
       or old.lead_id is null then
      raise exception 'DOCUMENT_IDENTITY_IMMUTABLE';
    end if;
    select company_id into assigned_company_id
      from leads where lead_id=old.lead_id and partner_id=old.partner_id;
    if not found or assigned_company_id is distinct from new.company_id then
      raise exception 'DOCUMENT_COMPANY_ASSIGNMENT_MISMATCH';
    end if;
  end if;

  if old.deleted_at is not null and new.deleted_at is distinct from old.deleted_at then
    raise exception 'DOCUMENT_DELETION_IMMUTABLE';
  end if;
  return new;
end;
$document_identity$;

with linked as (
  update documents d
     set company_id=l.company_id
    from leads l
   where d.lead_id=l.lead_id
     and d.partner_id=l.partner_id
     and d.company_id is null
     and d.category='partner_source_material'
     and d.audience='assigned_parties_and_admin'
     and l.company_id is not null
  returning d.document_id,d.company_id
)
insert into document_audit_events(document_id,document_version_id,actor_subject,action,details,created_at)
select document_id,null,'system:migration:20261225_partner_source_document_assignment',
       'document.assigned_company_linked',jsonb_build_object('companyId',company_id),now()
  from linked;

commit;
