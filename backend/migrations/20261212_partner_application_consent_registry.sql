-- Separate electronic consent registry for partner applications.
-- Draft template remains inactive until Russian legal review and operator/processor verification.
create table if not exists partner_application_consent_text_versions (
  version text primary key,
  text_content text not null,
  sha256_hex char(64) not null check (sha256_hex ~ '^[0-9a-f]{64}$'),
  active boolean not null default false,
  created_at timestamptz not null default now()
);
create unique index if not exists partner_application_consent_one_active_idx
  on partner_application_consent_text_versions((active)) where active=true;

with template(version,text_content) as (
 values (
  'partner-application-draft-2026-12-12',
  $partner$
Я, {{SUBJECT_NAME}}, свободно, своей волей и в своём интересе даю Оператору — физическому лицу Дашкевичу Иосифу Иосифовичу, ИНН 668203328452, адрес: Российская Федерация, Свердловская область, город Невьянск, улица Кировградская, дом 3, email для обращений по персональным данным: iosifdashkevich@gmail.com, отдельное согласие на обработку моих персональных данных в связи с рассмотрением моей заявки на подключение к партнёрской платформе OBEKTIKA и последующим партнёрским взаимодействием в случае одобрения заявки.

Цели обработки: получение и рассмотрение моей заявки; связь со мной; проверка предоставленных сведений и принятие решения о подключении; создание и администрирование моего партнёрского аккаунта после одобрения; обеспечение входа и восстановления доступа по email; ведение учёта моих рекомендаций, статусов заявок, начислений и фактически произведённых выплат; направление необходимых сервисных уведомлений; защита платформы, предотвращение злоупотреблений и исполнение обязанностей Оператора, установленных законом.

Перечень данных: фамилия, имя, отчество либо сообщённое мной имя; номер телефона; адрес электронной почты; город; направление деятельности и роль; сведения о компании, ИП или месте работы, если я их указываю; должность и деловые контактные сведения, если указаны; комментарии и иные сведения, добровольно сообщённые мной в заявке; идентификаторы заявки и аккаунта, реферальный код, статусы заявки/аккаунта и подтверждения email; сведения о рекомендациях, заявках клиентов, начислениях и выплатах, формируемые в ходе партнёрского взаимодействия; технические сведения о сессиях и событиях безопасности. Не указывайте в свободных полях специальные категории персональных данных, сведения о здоровье, политических или религиозных взглядах.

Действия Оператора: сбор, запись, систематизация, накопление, хранение, уточнение, извлечение, использование, передача техническим обработчикам в необходимом объёме, блокирование, удаление и уничтожение; автоматизированная обработка и обработка без использования средств автоматизации в необходимых случаях. Пароль в открытом виде не хранится. Email используется как логин и адрес для подтверждения/восстановления доступа; номер телефона является обязательным контактным реквизитом и не используется как логин.

Настоящее согласие разрешает обработку данных Оператором OBEKTIKA для указанных целей и не разрешает передачу моих персональных данных строительной компании, иному партнёру или рекламному получателю. Доступ к данным предоставляется уполномоченным лицам Оператора и фактическим обработчикам платформы только в объёме, необходимом для работы сервиса, при наличии надлежащего правового оформления и соблюдении требований законодательства. Передача клиентских данных строительной компании регулируется отдельным согласием самого клиента и не основывается на настоящем согласии партнёра.

Срок действия: для отклонённой заявки — до принятия решения и не более 30 календарных дней после него, если дальнейшее хранение не требуется по закону или для защиты прав сторон; для одобренной заявки — в течение партнёрских отношений и далее в части документов, которые подлежат хранению по самостоятельному законному основанию. Сведения о начислениях, выплатах и первичных финансовых документах хранятся отдельно в сроки, установленные законодательством. Технические журналы и доказательство согласия хранятся в пределах утверждённого регламента хранения и уничтожения.

Отзыв: заявление направляется на iosifdashkevich@gmail.com с темой «Отзыв согласия партнёра OBEKTIKA». После отзыва Оператор прекращает обработку на основании согласия и уничтожает данные, если отсутствует иное законное основание для продолжения обработки. Отзыв не влияет на законность обработки, осуществлённой до его получения, и не отменяет обязательное хранение документов, предусмотренное законом.

Я прочитал(а) настоящий текст, понимаю цели, перечень данных, действия и сроки обработки и подтверждаю согласие отдельным действием на этой странице. Политика обработки персональных данных: https://obektika.ru/privacy.html.
$partner$
 )
)
insert into partner_application_consent_text_versions(version,text_content,sha256_hex,active)
select version,text_content,encode(digest(convert_to(text_content,'UTF8'),'sha256'),'hex'),false
from template
on conflict(version) do nothing;

create table if not exists partner_application_consent_records (
  application_id uuid primary key references partner_applications(application_id) on delete restrict,
  text_version text not null references partner_application_consent_text_versions(version) on delete restrict,
  template_sha256 char(64) not null check (template_sha256 ~ '^[0-9a-f]{64}$'),
  text_sha256 char(64) not null check (text_sha256 ~ '^[0-9a-f]{64}$'),
  text_snapshot_cipher text not null,
  subject_email_hash char(64) not null check (subject_email_hash ~ '^[0-9a-f]{64}$'),
  granted_at timestamptz not null,
  capture_method text not null check (capture_method in ('separate_checkbox','server_signed_receipt')),
  receipt_nonce char(64) check (receipt_nonce is null or receipt_nonce ~ '^[0-9a-f]{64}
  checkbox_checked boolean not null check (checkbox_checked=true),
  created_at timestamptz not null default now()
);
create index if not exists partner_application_consent_date_idx
  on partner_application_consent_records(granted_at desc);
alter table partner_application_consent_records
  add column if not exists receipt_nonce char(64);
alter table partner_application_consent_records
  drop constraint if exists partner_application_consent_records_capture_method_check;
do $
begin
  if not exists (
    select 1 from pg_constraint
    where conrelid=to_regclass('partner_application_consent_records')
      and conname='partner_application_consent_capture_method_check'
  ) then
    alter table partner_application_consent_records
      add constraint partner_application_consent_capture_method_check
      check (capture_method in ('separate_checkbox','server_signed_receipt'));
  end if;
end $;
create unique index if not exists partner_application_consent_receipt_nonce_idx
  on partner_application_consent_records(receipt_nonce) where receipt_nonce is not null;

create or replace function protect_partner_application_consent_record()
returns trigger language plpgsql as $partner_consent$
begin
  raise exception 'PARTNER_APPLICATION_CONSENT_EVIDENCE_IMMUTABLE';
end;
$partner_consent$;
drop trigger if exists partner_application_consent_immutable_guard on partner_application_consent_records;
create trigger partner_application_consent_immutable_guard
before update or delete on partner_application_consent_records
for each row execute function protect_partner_application_consent_record();
),
  checkbox_checked boolean not null check (checkbox_checked=true),
  created_at timestamptz not null default now()
);
create index if not exists partner_application_consent_date_idx
  on partner_application_consent_records(granted_at desc);

create or replace function protect_partner_application_consent_record()
returns trigger language plpgsql as $partner_consent$
begin
  raise exception 'PARTNER_APPLICATION_CONSENT_EVIDENCE_IMMUTABLE';
end;
$partner_consent$;
drop trigger if exists partner_application_consent_immutable_guard on partner_application_consent_records;
create trigger partner_application_consent_immutable_guard
before update or delete on partner_application_consent_records
for each row execute function protect_partner_application_consent_record();
