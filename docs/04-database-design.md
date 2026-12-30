# طراحی دیتابیس PostgreSQL و Redis پروژه NR

این سند مدل داده رابطه‌ای (PostgreSQL 16+) به‌عنوان **Source of Truth** و ساختار کلیدهای لحظه‌ای (Redis 7+) را برای مدیریت سلسله‌مراتبی، شناسه ثابت ۱۲ رقمی، سهمیه‌ها، نشست‌ها، دستگاه‌ها و ممیزی امنیتی تعریف می‌کند.

فایل اجرایی مهاجرت اولیه در مسیر [0001_init.sql](file:///c:/Git/NR/db/migrations/0001_init.sql) قرار دارد.

---

## ۱. نمودار روابط موجودیت‌ها (ER Diagram)

```mermaid
erDiagram
    ACCOUNTS ||--o| RESELLERS : "is reseller"
    ACCOUNTS ||--o| ADMINS : "is admin"
    ACCOUNTS ||--o| USERS : "is user"
    ACCOUNTS ||--o{ AUTH_SESSIONS : "has active"
    ACCOUNTS ||--o{ ACCOUNT_VERIFICATIONS : "verifies channels"
    ACCOUNTS ||--o{ AUTH_LOCKOUTS : "rate/lock records"

    RESELLERS ||--o{ ADMINS : "manages"
    RESELLERS ||--o{ SECURITY_CODES : "owns"
    ADMINS ||--o{ USERS : "manages"
    ADMINS ||--o{ SECURITY_CODES : "owns"

    USERS ||--o{ DEVICES : "registers"
    USERS ||--o{ SECURITY_CODES : "owns"
    USERS ||--o{ USER_POLICIES : "trust/block/hours"
    RETIRED_PUBLIC_IDS }o--|| USERS : "never reused"

    REMOTE_SESSIONS }o--|| USERS : "supporter"
    REMOTE_SESSIONS }o--|| USERS : "supportee"
    REMOTE_SESSIONS }o--|| DEVICES : "target device"
    REMOTE_SESSIONS }o--o| RELAY_NODES : "uses fallback"

    ACCOUNTS ||--o{ AUDIT_LOGS : "actor"
```

---

## ۲. جداول اصلی PostgreSQL

### ۲.۱. هویت و احراز هویت
- **`accounts`**: جدول واحد تمام حساب‌های ورود (`root_admin`, `reseller`, `admin`, `user`) شامل ایمیل، تلفن، تلگرام، وضعیت تأیید هر کانال، هش رمز عبور (Argon2id)، کلید رمزگذاری‌شده TOTP، وضعیت حساب (`active`, `disabled`, `locked_temp`, `locked_perm`, `deleted`) و روش منتخب دریافت کد تأیید.
- **`auth_sessions`**: نشست‌های فعال JWT/Refresh Token همراه با هش Refresh Token، شناسه خانواده (`family_id`) برای Reuse Detection، اثر انگشت دستگاه، IP و امکان خروج از سایر دستگاه‌ها.
- **`account_verifications`**: رکوردهای تأیید ایمیل/تلفن/تلگرام و تغییرهای معلق (`pending_value`) تا پیش از تأیید، مقدار قبلی جایگزین نشود.
- **`auth_lockouts`**: سابقه قفل‌های سه‌ساعته و تکرار تخلف‌ها بر اساس `account`, `ip_bucket`, `device_fp` جهت تصمیم‌گیری امن ضد-Lockout DoS.

### ۲.۲. ساختار سلسله‌مراتبی و سهمیه‌ها
- **`resellers`**: متصل به `accounts`؛ شامل سقف `max_admins`, `max_live_users`, `max_concurrent_sessions`, وضعیت فعال/غیرفعال و سیاست پایان نشست (`graceful` / `immediate`).
- **`admins`**: متصل به `accounts` و `resellers`؛ شامل سقف `max_users` (اختیاری/تخصیصی)، `max_live_users`, `max_concurrent_sessions` و وضعیت فعال/غیرفعال.
- **`users`**: متصل به `accounts`, `admins`, `resellers`؛ شامل **شناسه ثابت ۱۲ رقمی (`public_id CHAR(12)`)** و کلید `UNIQUE`.
- **`retired_public_ids`**: نگهداری دائمی شناسه‌های حذف‌شده برای جلوگیری قطعی از بازیافت و تخصیص مجدد.
- **`security_codes`**: نگهداری کدهای امنیتی (`reseller`, `admin`, `user`) به‌صورت **هش‌شده** (مجزا از کلیدهای رمزگذاری)، با امکان چرخش (`revoked_at`) و برچسب/پیشوند نمایشی.

**کنترل یکپارچگی سهمیه (تریگر PostgreSQL):**
در فایل `0001_init.sql`، تریگرهای `BEFORE INSERT OR UPDATE` با قفل ردیف ریسلر (`FOR UPDATE`) تضمین می‌کنند:
1. تعداد مدیران فعال یک ریسلر از `resellers.max_admins` بیشتر نشود.
2. مجموع `max_live_users` مدیران یک ریسلر از `resellers.max_live_users` بیشتر نشود.
3. مجموع `max_concurrent_sessions` مدیران یک ریسلر از `resellers.max_concurrent_sessions` بیشتر نشود.
4. همین قواعد هنگام کاهش سقف یک ریسلر توسط Root Admin نیز بررسی می‌شوند.

### ۲.۳. دستگاه‌ها، دسترسی بدون حضور و سیاست‌های امنیتی کاربر
- **`devices`**: پشتیبانی از چند دستگاه به ازای هر کاربر (`user_id`, `device_uid`, `name`, `os_name`, `os_version`, `client_version`, `public_key_ed25519`, `unattended_enabled`, `unattended_verifier_hash`, `last_seen_at`, `is_revoked`).
- **`user_trust_rules`**: فهرست کاربران مورد اعتماد (`trusted`) یا مسدودشده (`blocked`) به ازای هر کاربر/دستگاه.
- **`user_access_windows`**: محدودیت روزها و ساعات مجاز اتصال (مثلاً شنبه تا چهارشنبه ۰۹:۰۰–۱۸:۰۰ با منطقه زمانی).

### ۲.۴. نشست‌های ریموت، زیرساخت و گزارش‌گیری
- **`relay_nodes`**: ثبت سرورهای Relay (شناسه، منطقه، آدرس عمومی، ظرفیت، وضعیت سلامت، آخرین heartbeat و متریک‌های خلاصه).
- **`remote_sessions`**: سابقه و وضعیت نشست‌های پشتیبانی (`supporter_user_id`, `supportee_user_id`, `supportee_device_id`, `transport_mode: p2p|relay`, `relay_id`, `started_at`, `ended_at`, `duration_sec`, `avg_rtt_ms`, `avg_loss_pct`, `bytes_up`, `bytes_down`, `result`, `granted_permissions`).
- **`audit_logs`**: لاگ غیرقابل تغییر (`append-only`) تمام تغییرات مدیریتی و رویدادهای امنیتی بدون هیچ اطلاعات محرمانه.
- **`app_releases`** و **`system_settings`**: مدیریت نسخه‌های کلاینت، امضای دیجیتال Ed25519، هش SHA-256، حداقل نسخه مجاز (`min_supported_version`) و تنظیمات سراسری سامانه.

---

## ۳. ساختار کلیدها در Redis (وضعیت لحظه‌ای)

| کلید | نوع | TTL | توضیح |
|---|---|---|---|
| `presence:device:{device_id}` | Hash | 45s (heartbeat) | وضعیت `live`/`in_session`/`offline`, `admin_id`, `reseller_id`, `relay_region`, `client_ver`, `nat_type` |
| `presence:user:{user_id}:live` | Set | 60s | لیست `device_id`های آنلاین این کاربر |
| `presence:supporter:{user_id}` | Hash | 45s | وضعیت مستقل نقش ساپورت‌کننده (`idle`, `connecting`, `supporting`, `active_session_ids`) |
| `quota:admin:{admin_id}:live` | Set | — (cleanup) | شناسه‌های دستگاه‌های زنده فعال زیرمجموعه مدیر |
| `quota:admin:{admin_id}:sess` | Set | — (cleanup) | شناسه‌های نشست‌های فعال (In Session) زیرمجموعه مدیر |
| `quota:reseller:{reseller_id}:live` | Set | — (cleanup) | شمارنده/مجموعه دستگاه‌های زنده ریسلر |
| `quota:reseller:{reseller_id}:sess` | Set | — (cleanup) | شمارنده/مجموعه نشست‌های فعال ریسلر |
| `session:{session_id}` | Hash | 24h (sliding) | متادیتای موقت نشست، `transport_mode`, `relay_id`, `started_at` |
| `auth:fail:acc_ip:{h}` | Counter | 3h | تعداد تلاش‌های ناموفق ترکیب `(حساب + IP)` |
| `auth:fail:acc_dev:{h}` | Counter | 3h | تعداد تلاش‌های ناموفق ترکیب `(حساب + دستگاه)` |
| `auth:fail:ip:{h}` | Counter | 15m / 3h | تعداد تلاش‌های ناموفق IP |
| `auth:otp:{channel}:{target_h}` | String | 5m–10m | هش OTP یک‌بارمصرف |
| `pubsub:policy.revoke` | Channel | — | ارسال فوری رویداد غیرفعال‌سازی مدیر/ریسلر/دستگاه به سرورها و Relayها |
| `pubsub:signal:{device_id}` | Channel | — | ارسال پیام‌های Signaling و درخواست نشست به نود دارای اتصال WebSocket |

---

## ۴. سیاست نگهداری داده (Retention) و پشتیبان‌گیری
- **`remote_sessions`**: پارتیشن‌بندی ماهانه (PostgreSQL Range Partitioning) در محیط عملیاتی؛ نگهداری پیش‌فرض ۱۸۰ روز آنلاین + آرشیو فشرده.
- **`audit_logs`**: پارتیشن‌بندی ماهانه؛ نگهداری حداقل ۱ سال و عدم مجوز `UPDATE/DELETE` برای کاربر اپلیکیشن.
- **پشتیبان‌گیری:** `pg_basebackup` + آرشیو WAL برای Point-in-Time Recovery (PITR) روزانه رمزگذاری‌شده در فضای ابری/خارجی.
