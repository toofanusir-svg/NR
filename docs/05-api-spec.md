# مشخصات API پروژه NR (REST & WebSocket)

قرارداد کامل و قابل استفاده با ابزارهای OpenAPI در فایل [openapi.yaml](file:///c:/Git/NR/docs/openapi.yaml) قرار دارد. این سند قراردادهای عمومی، خطاها و کانال‌های WebSocket را خلاصه می‌کند.

---

## ۱. قراردادهای عمومی REST API

- **Base URL:** `/api/v1`
- **فرمت:** `application/json; charset=utf-8`
- **احراز هویت:** هدر `Authorization: Bearer <access_token>` (JWT امضاشده با EdDSA)
- **صفحه‌بندی:** `?page=1&page_size=25` (یا Cursor-based برای لاگ‌های حجیم)
- **Idempotency:** پشتیبانی از هدر `Idempotency-Key` برای عملیات حساس (ایجاد ریسلر، مدیر، صدور نشست)
- **Rate Limit Headers:** `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`

### ساختار استاندارد پاسخ خطا
```json
{
  "error": {
    "code": "QUOTA_LIVE_LIMIT_REACHED",
    "message": "سقف مجاز کاربران زنده برای این مدیر تکمیل شده است.",
    "request_id": "req_01JXYZ..."
  }
}
```

### کدهای خطای کلیدی
| کد | HTTP | توضیح |
|---|---|---|
| `AUTH_INVALID_CREDENTIALS` | 401 | پیام واحد و غیرمفصح برای خطای ورود/قفل حساب |
| `AUTH_MFA_REQUIRED` | 401 | نیاز به تکمیل چالش TOTP یا OTP |
| `AUTH_REFRESH_REUSED` | 401 | تشخیص استفاده مجدد از Refresh Token و ابطال کل خانواده نشست |
| `FORBIDDEN_SCOPE` | 403 | تلاش برای دسترسی خارج از سلسله‌مراتب مجاز |
| `QUOTA_ADMIN_LIMIT_REACHED` | 409 | تکمیل سقف مدیران ریسلر |
| `QUOTA_LIVE_LIMIT_REACHED` | 409 | تکمیل سقف کاربران زنده مدیر یا ریسلر |
| `QUOTA_SESSION_LIMIT_REACHED` | 409 | تکمیل سقف نشست‌های هم‌زمان |
| `CLIENT_VERSION_UNSUPPORTED` | 426 | نسخه کلاینت پایین‌تر از `min_supported_version` است |
| `RATE_LIMITED` | 429 | عبور از نرخ مجاز درخواست |

---

## ۲. گروه‌های Endpoint در REST API

| گروه | مسیر پایه | کاربران مجاز |
|---|---|---|
| **Auth** | `/api/v1/auth/*` | عمومی / تمام کاربران (ورود، ثبت‌نام، تأیید ایمیل، OTP، TOTP، بازیابی، خروج) |
| **Profile & Sessions** | `/api/v1/me/*` | تمام کاربران احراز هویت‌شده (ویرایش پروفایل، تغییر رمز با تأیید دوگانه، نشست‌های فعال) |
| **Resellers** | `/api/v1/resellers/*` | Root Admin (ایجاد، ویرایش، سهمیه، کد امنیتی، غیرفعال‌سازی) |
| **Admins** | `/api/v1/admins/*` | Root Admin و Reseller مربوطه |
| **Users** | `/api/v1/users/*` | Root Admin، Reseller و Admin مربوطه |
| **Devices & Policies** | `/api/v1/devices/*` | مالک دستگاه و مدیران مجاز (مدیریت دستگاه، Unattended، اعتماد/مسدودسازی، ساعات مجاز) |
| **Sessions & Reports** | `/api/v1/sessions/*` | بر اساس محدوده دسترسی (`tenant_scope`) |
| **Relays & Monitoring** | `/api/v1/infra/*` | Root Admin (جزئیات کامل) / Reseller (خلاصه) |
| **Updates & Settings** | `/api/v1/updates/*`, `/api/v1/settings/*` | بررسی نسخه (عمومی/کلاینت)، مدیریت انتشار و تنظیمات (Root Admin) |

---

## ۳. پروتکل WebSocket (Rendezvous & Signaling)

- **آدرس:** `wss://<host>/ws/v1/signal`
- **احراز هویت:** ارسال پیام `auth` در اولین فریم (همراه با `access_token`, `device_uid`, `client_version`, `capabilities`) تا توکن در URL/لاگ پروکسی ثبت نشود.

### پیام‌های کلاینت → سرور
| `type` | کاربرد |
|---|---|
| `auth` | احراز هویت اولیه اتصال WebSocket و بررسی `min_supported_version` |
| `heartbeat` | به‌روزرسانی حضور (`Live`) و آمار لحظه‌ای شبکه |
| `session.request` | درخواست اتصال به شناسه ۱۲ رقمی مقصد (`target_public_id`, `mode`, `requested_perms`) |
| `session.accept` / `session.reject` | پاسخ ساپورت‌شونده همراه با `ephemeral_pubkey` و `granted_perms` |
| `ice.candidate` | ارسال کاندیدای شبکه برای Hole Punching |
| `session.mode_changed` | گزارش انتقال نشست بین `p2p` و `relay` |
| `session.stats` | گزارش دوره‌ای کیفیت (RTT, Loss, Jitter, FPS, Bytes) |
| `session.close` | پایان نشست و آزادسازی سهمیه |

### پیام‌های سرور → کلاینت
| `type` | کاربرد |
|---|---|
| `auth.ok` | تأیید اتصال، `public_id` ۱۲ رقمی و لیست Relayهای پیشنهادی |
| `session.incoming` | اعلام درخواست اتصال ورودی به ساپورت‌شونده |
| `session.approved` | ارسال `SessionTicket` امضاشده + کاندیداهای همتا + لیست Relay |
| `session.denied` | رد درخواست (عدم دسترسی، آفلاین بودن، سقف سهمیه، خارج از ساعات مجاز) |
| `ice.candidate` | هدایت کاندیدای همتا |
| `policy.revoke` | دستور قطع فوری نشست یا لغو دسترسی Unattended |
| `update.notice` | اطلاع‌رسانی نسخه جدید یا اجبار به به‌روزرسانی |
