-- OBEKTIKA: draft consent copy must not become operational before legal approval.
-- Safe to apply after the consent registry migration; no evidence or requests are changed.
update consent_text_versions
set active=false
where (purpose='client_processing' and version='client-processing-v1')
   or (purpose='company_transfer' and version='company-transfer-v1');
