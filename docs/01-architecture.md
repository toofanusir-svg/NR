# معماری تفصیلی پروژه NR (نسخه ۱.۰)

این سند معماری فنی کلان و جزءبه‌جزء پلتفرم ریموت دسکتاپ **NR** را بر اساس سند نیازمندی‌های نسخه ۱.۰ تعریف می‌کند.

---

## ۱. اصول بنیادین معماری

1. **جداسازی کامل هسته ریموت از پنل مدیریت:** موتور انتقال تصویر/صدا/ورودی (`nr-core`, `nr-service`, `nr-agent`) مستقل از سرویس‌های مدیریت حساب و سهمیه (`nr-server` Management API و `apps/web-panel`) عمل می‌کند.
2. **اولویت اتصال مستقیم P2P:** هر نشست ریموت ابتدا از طریق Signaling و NAT Traversal (QUIC/UDP Hole Punching) سعی در برقراری ارتباط مستقیم دارد و تنها در صورت شکست (NAT سخت‌گیرانه یا CGNAT دوطرفه) به سرور Relay منتقل می‌شود؛ سپس با پایش دوره‌ای امکان ارتقای مجدد به P2P بررسی می‌شود.
3. **Relay دانش‌صفر (Zero-Knowledge):** سرور Relay صرفاً بسته‌های رمزگذاری‌شده E2EE را بر اساس توکن مجاز (Session Ticket) جابه‌جا می‌کند و هیچ دسترسی به کلید نشست یا محتوای تصویر، صدا، چت و فایل ندارد.
4. **کنترل سمت سرور سهمیه‌ها و مجوزها:** هرگونه بررسی سلسله‌مراتب (`Root Admin → Reseller → Admin → User`)، سقف کاربران زنده (`Live`) و سقف نشست‌های هم‌زمان (`In Session`) به‌صورت اتمیک در سمت سرور (PostgreSQL + Redis) انجام می‌شود.
5. **معماری دوقطبی ویندوز (Service + Agent):** تفکیک فرآیند شبکه و احراز هویت (Windows Service با دسترسی SYSTEM) از فرآیند تعامل با دسکتاپ کاربر (Desktop Agent در نشست فعال/Winlogon/RDP).

---

## ۲. نمای کلی سامانه (System Context)

```mermaid
flowchart TB
    subgraph Clients["کلاینت‌های دسکتاپ و وب"]
        UC["User Client (Windows)\nTauri + nr-service + nr-agent"]
        AC["Admin Client (Windows)\nTauri + nr-service + nr-agent"]
        WP["Web Panel (React + TS)\nRoot / Reseller / Admin"]
    end

    subgraph ControlPlane["لایه کنترل و مدیریت (Control Plane)"]
        GW["Reverse Proxy / TLS 1.3\nRate Limit + WAF"]
        AUTH["Auth Service\nJWT / Refresh / TOTP / Lockout"]
        MGMT["Management API\nHierarchy / Quotas / Audit / Updates"]
        RND["Rendezvous & Signaling\nPresence / Hole Punch / Ticket"]
        MON["Monitoring & Audit Service\nMetrics / Logs / Alerts"]
    end

    subgraph DataPlane["لایه داده (Data Plane)"]
        RELAY1["Relay Node (Region A)\nZero-Knowledge E2EE Forwarder"]
        RELAY2["Relay Node (Region B)\nZero-Knowledge E2EE Forwarder"]
    end

    subgraph Storage["ذخیره‌سازی"]
        PG[("PostgreSQL 16+\nSource of Truth")]
        RD[("Redis 7+\nLive Presence & Locks")]
    end

    UC <-->|TLS 1.3 / WSS| GW
    AC <-->|TLS 1.3 / WSS| GW
    WP <-->|HTTPS / WSS| GW

    GW --> AUTH
    GW --> MGMT
    GW --> RND
    MON --> PG

    AUTH --> PG
    AUTH --> RD
    MGMT --> PG
    MGMT --> RD
    RND --> RD
    RND --> PG

    UC <-.->|"P2P (QUIC/UDP E2EE - Priority 1)"| AC
    UC <-->|"Relay Fallback (QUIC/TCP TLS E2EE)"| RELAY1
    AC <-->|"Relay Fallback (QUIC/TCP TLS E2EE)"| RELAY1
    RELAY1 -.->|"Cross-Region Mesh (Optional)"| RELAY2
    RND -.->|"Signed Relay Ticket & Health"| RELAY1
    RND -.->|"Signed Relay Ticket & Health"| RELAY2
```

---

## ۳. اجزای اصلی و مرزبندی سرویس‌ها

### ۳.۱. سرور مرکزی (`crates/nr-server`)
در فازهای اولیه به‌صورت **Modular Monolith** (تک باینری با ماژول‌های ایزوله) توسعه داده می‌شود تا استقرار، دیباگ و تراکنش‌های سهمیه ساده و اتمیک باشد؛ در زمان افزایش مقیاس، هر ماژول به‌راحتی به سرویس مستقل تفکیک می‌شود:

| ماژول | مسئولیت | ذخیره‌سازی اصلی |
|---|---|---|
| `auth` | ورود/خروج، تأیید ایمیل/تلفن/تلگرام، TOTP، مدیریت نشست‌ها، سیاست ضد Brute-Force و Rate Limit | PostgreSQL + Redis |
| `identity` | تخصیص اتمیک شناسه ثابت ۱۲ رقمی (غیرقابل بازیافت)، مدیریت کدهای امنیتی ریسلر/مدیر/کاربر | PostgreSQL |
| `hierarchy` | CRUD و ایزوله‌سازی داده (Multi-Tenant Isolation) برای `Root → Reseller → Admin → User` | PostgreSQL |
| `quota` | رزرو و آزادسازی اتمیک ظرفیت `Live` و `In Session`، قطع اتصال نشست‌ها در صورت غیرفعال‌سازی مدیر/ریسلر | PostgreSQL + Redis (Lua) |
| `rendezvous` | مدیریت heartbeat، کشف همتا (Peer Discovery)، انتخاب نزدیک‌ترین Relay سالم | Redis |
| `signaling` | تبادل کاندیداهای ICE/UDP، هماهنگی Hole Punching، صدور `SessionTicket` امضاشده (Ed25519) | Redis (Pub/Sub) |
| `updates` | انتشار نسخه‌های کلاینت، حداقل نسخه مجاز، توزیع هش و امضای دیجیتال | PostgreSQL + Object Storage |
| `monitoring` | ثبت رویدادهای اتصال/تراکنش بدون اطلاعات حساس، متریک‌های Prometheus | PostgreSQL + Metrics |

### ۳.۲. سرورهای Relay (`crates/nr-relay`)
- Stateless تا حد امکان؛ بدون دسترسی مستقیم به دیتابیس کاربران.
- اعتبارسنجی `SessionTicket` فقط با کلید عمومی سرور مرکزی (Ed25519).
- جفت‌سازی دو سمت نشست (Supporter ↔ Supportee) و انتقال فریم‌های رمزگذاری‌شده با کنترل پهنای باند (`max_bps`) و تایم‌اوت بیکاری.
- گزارش دوره‌ای آمار ترافیک/سلامت/CPU/RAM به سرویس Monitoring از طریق توکن mTLS یا HMAC امضاشده.
- امکان استقرار چندگانه در مناطق جغرافیایی مختلف (EU/TR/IR/ME/...) و انتخاب هوشمند بر اساس RTT و بار فعلی.

### ۳.۳. ساختار کلاینت ویندوز (دو فرآیند مستقل)

```mermaid
flowchart LR
    subgraph Session0["Windows Session 0 (SYSTEM)"]
        SVC["nr-service\nNetwork / Auth / Heartbeat\nQUIC & Relay / Session Broker\nUnattended Auth / Auto-Update"]
    end

    subgraph UserSession["Active Console / Winlogon / RDP Session"]
        AGT["nr-agent\nScreen Capture (DXGI/WGC)\nEncoder (H.264/AV1/VP9)\nInput Injection / Audio / Clipboard"]
    end

    subgraph DesktopUI["Interactive User Session"]
        UI["apps/desktop-client (Tauri)\nRTL Persian UI\nUser Mode / Admin Mode\nSettings / Chat / File Manager"]
    end

    SVC <-->|"Named Pipe + Per-Session ACL\nAuthenticated Local IPC"| AGT
    SVC <-->|"Named Pipe + ACL\nControl & State IPC"| UI
    AGT -.->|"Shared Memory Ring Buffer\n(Zero-Copy Video Frames)"| UI
```

**مزایای این معماری:**
- اجرا پیش از Login ویندوز (دسترسی به صفحه Winlogon و UAC پس از راه‌اندازی `nr-agent` در دسکتاپ امن).
- پشتیبانی از چندین نشست هم‌زمان Windows و نشست‌های RDP (یک نمونه `nr-agent` برای هر Session ID فعال).
- عدم نگهداری رمز عبور و کلیدهای خصوصی سرویس در رابط کاربری وب‌ویو (Tauri).
- قابلیت بازنویسی یا جایگزینی لایه UI در آینده یا پورت به Linux/macOS بدون دست‌زدن به هسته.

---

## ۴. جریان‌های اصلی سامانه

### ۴.۱. ثبت‌نام و تخصیص شناسه ثابت ۱۲ رقمی
1. کاربر با ایمیل + رمز عبور + **کد امنیتی مدیر** (جهت اتصال به مدیر و ریسلر مربوطه) ثبت‌نام می‌کند.
2. کد تأیید ایمیل ارسال و تأیید می‌شود (پیش از تأیید، شناسه فعال نمی‌شود).
3. سرور از جدول `user_id_pool` (یا توالی رمزنگاری‌شده با بررسی عدم تکرار در `retired_public_ids`) یک شناسه یکتای ۱۲ رقمی تولید و برای همیشه به `account_id` متصل می‌کند.
4. نصب مجدد ویندوز یا اضافه‌کردن دستگاه جدید تنها یک رکورد جدید در `devices` می‌سازد و شناسه ۱۲ رقمی کاربر تغییر نمی‌کند.
5. در صورت حذف حساب کاربر، شناسه ۱۲ رقمی به جدول `retired_public_ids` منتقل شده و هرگز به کاربر دیگری داده نمی‌شود.

### ۴.۲. وضعیت کاربر (`Offline` / `Live` / `In Session`) و سهمیه
- وضعیت `Live` و `In Session` برای **نقش ساپورت‌شونده** و وضعیت فعالیت **ساپورت‌کننده** به‌صورت **مستقل** در Redis ثبت می‌شوند.
- کنترل سهمیه در دو لایه انجام می‌شود:
  - **تخصیص ایستا (PostgreSQL):** هنگام تعریف یا ویرایش سقف یک مدیر، تراکنش `SELECT ... FOR UPDATE` روی ریسلر بررسی می‌کند که `SUM(admins.max_live_users) <= reseller.max_live_users` و `SUM(admins.max_concurrent_sessions) <= reseller.max_concurrent_sessions`.
  - **اجرای لحظه‌ای (Redis Atomic Lua):** هنگام Live شدن دستگاه یا شروع نشست، اسکریپت اتمیک Redis ظرفیت لحظه‌ای مدیر و ریسلر را هم‌زمان بررسی و رزرو می‌کند.
- با قطع heartbeat (مثلاً ۴۵ ثانیه بدون ping) یا قطع نشست، TTL و رویداد cleanup به‌صورت خودکار سهمیه را آزاد می‌کنند.
- با غیرفعال‌شدن یک مدیر یا ریسلر:
  - نشست‌های جدید فوراً رد می‌شوند.
  - رویداد `policy.revoke` از طریق Redis Pub/Sub به `nr-server` و `nr-relay` ارسال می‌شود تا بر اساس سیاست (`graceful` یا `immediate`) نشست‌های فعال خاتمه یابند.

### ۴.۳. برقراری نشست ریموت و Unattended Access
```mermaid
sequenceDiagram
    participant S as Supporter Client
    participant C as Central Server (Rendezvous/Signaling)
    participant T as Supportee Service (nr-service)
    participant R as Relay Node

    S->>C: SessionRequest(target_id, mode, permissions)
    C->>C: Verify auth, hierarchy/trust/block list, hours, quota
    C->>T: IncomingSessionOffer(session_id, supporter_info, mode, pubkey)
    alt Attended Mode
        T->>T: Show consent dialog & allowed permissions
    else Unattended Mode
        T->>T: Verify Argon2id challenge/proof for device unattended secret
    end
    T-->>C: SessionAccept(ephemeral_pubkey, candidates, granted_perms)
    C-->>S: SessionApproved(ticket, relay_list, peer_candidates)
    par Attempt P2P
        S->>T: QUIC/UDP Hole Punching
    end
    alt P2P Succeeds
        S<<->>T: E2EE Direct Stream (Noise/X25519 + ChaCha20-Poly1305)
    else P2P Fails (Strict NAT / CGNAT)
        S->>R: Connect + SessionTicket (E2EE payload)
        T->>R: Connect + SessionTicket (E2EE payload)
        S<<->>T: E2EE Relayed Stream (Zero-Knowledge)
    end
```

---

## ۵. ساختار مخزن (Monorepo)

| مسیر | توضیح |
|---|---|
| `docs/` | مستندات معماری، امنیت، پروتکل، دیتابیس، API، نقشه راه و `openapi.yaml` |
| `db/migrations/` | فایل‌های مهاجرت PostgreSQL |
| `crates/nr-proto` | تعاریف پروتکل، شناسه ۱۲ رقمی، کدهای امنیتی، انواع فریم و جریان‌ها |
| `crates/nr-crypto` | طراحی و رابط‌های رمزگذاری E2EE، امضای توکن/به‌روزرسانی، هش‌کردن امن |
| `crates/nr-core` | منطق دامنه مشترک، سیاست سهمیه، ماشین وضعیت کیفیت تصویر و نشست |
| `crates/nr-server` | اسکلت سرور مرکزی (Auth, Rendezvous, Signaling, API, Monitoring) |
| `crates/nr-relay` | اسکلت سرور Relay دانش‌صفر |
| `crates/nr-service` | اسکلت سرویس ویندوز (Session 0) |
| `crates/nr-agent` | اسکلت Desktop Agent (Session فعال/Winlogon/RDP) |
| `apps/web-panel` | اسکلت پنل وب `React + TypeScript + Vite` (پشتیبانی کامل فارسی و RTL) |
| `apps/desktop-client` | اسکلت کلاینت دسکتاپ `Tauri + React + TypeScript` (حالت کاربر و مدیر) |
| `infra/` | تنظیمات `docker-compose.yml` برای توسعه و زیرساخت پایه |

---

## ۶. توسعه‌پذیری آینده

- **پشتیبانی چندپلتفرمی:** فقط `nr-agent` و بخش lifecycle از `nr-service` وابسته به OS هستند (Windows فعلاً، در آینده macOS/Linux با traitهای انتزاعی `ScreenCapture`, `InputInjector`, `AudioBackend`, `SessionManager`).
- **فراتر از یک کلاینت UI:** `nr-service` از طریق IPC محلی استاندارد با هر رابطی (Tauri، Flutter، CLI یا سرویس‌های اتوماسیون سازمانی) کار می‌کند.
- **مقیاس‌پذیری افقی:** لایه `rendezvous`/`signaling` و `nr-relay` با Redis Pub/Sub و تیکت‌های Stateless آماده افزایش تعداد نودها بدون توقف سرویس (Zero-Downtime Scaling) هستند.
