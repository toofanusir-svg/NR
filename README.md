# پروژه NR — پلتفرم اختصاصی ریموت دسکتاپ و پشتیبانی از راه دور

**NR** یک پلتفرم مستقل ریموت دسکتاپ مشابه RustDesk است با زیرساخت اختصاصی، ساختار مدیریت سلسله‌مراتبی (`Root Admin → Reseller → Admin → User`)، رمزگذاری سرتاسری (ChaCha20-Poly1305)، اولویت اتصال مستقیم P2P و سرور Relay دانش‌صفر، همراه با **اسکریپت نصب یک‌خطی سرور**، **نصاب‌های مستقل کاربر و مدیر** و **سیستم به‌روزرسانی خودکار سرور و کلاینت**.

## نصب یک‌دستور روی سرور لینوکس (Ubuntu / Debian)

```bash
sudo bash scripts/install-server.sh --domain rd.example.com --email admin@example.com
```

یا برای نصب محلی بدون دامنه و SSL:
```bash
sudo bash scripts/install-server.sh --local-only
```

این اسکریپت به‌صورت خودکار:
1. PostgreSQL 16، Redis 7، Nginx و پیش‌نیازها را نصب می‌کند و اسکیمای [0001_init.sql](db/migrations/0001_init.sql) را بارگذاری می‌کند.
2. `nr-server` و `nr-relay` را با `cargo build --release` کامپایل و نصب می‌کند.
3. رمز Root Admin و `NR_TICKET_SECRET` را تولید و در `/etc/nr/nr.env` ذخیره می‌کند.
4. سرویس‌های `systemd` (`nr-server.service` و `nr-relay.service`) و Reverse Proxy Nginx (به‌همراه Certbot SSL در صورت تعیین دامنه) را راه‌اندازی می‌کند.
5. پس از نصب، پنل مدیریت فارسی/RTL روی `https://<domain>/panel` در دسترس است.

## حذف نصب (Uninstall) و نصب مجدد

```bash
# حذف سرویس‌ها، باینری‌ها و تنظیمات Nginx (با حفظ داده‌ها و رمزها)
sudo bash scripts/uninstall-server.sh

# حذف کامل (شامل داده‌ها، تنظیمات، دیتابیس PostgreSQL و کاربر سیستم nr)
sudo bash scripts/uninstall-server.sh --purge

# همراه با حذف گواهی SSL
sudo bash scripts/uninstall-server.sh --purge --remove-ssl --domain rd.example.com
```

## دریافت و تمدید خودکار SSL (Let's Encrypt)

اگر در زمان نصب پورت‌های `80` و `443` بسته بوده یا DNS هنوز تنظیم نشده بوده، پس از باز کردن پورت‌ها:

```bash
# دریافت SSL، تنظیم Nginx و فعال‌سازی تمدید خودکار (certbot.timer + reload hook)
sudo bash scripts/setup-ssl.sh --domain rd.example.com --email admin@example.com

# بررسی وضعیت گواهی و تایمر تمدید خودکار
sudo bash scripts/setup-ssl.sh --status

# تمدید دستی و Reload خودکار Nginx
sudo bash scripts/setup-ssl.sh --renew

# تست آزمایشی تمدید خودکار (Dry-run)
sudo bash scripts/setup-ssl.sh --dry-run
```

## به‌روزرسانی سرور (با Rollback خودکار)

```bash
# بررسی نسخه جدید از طریق سرور
nr-server --check-update https://rd.example.com

# اعمال آپدیت با بررسی SHA-256، بکاپ، Health Check و بازگشت خودکار در صورت خطا
sudo /opt/nr/bin/update-server.sh nr-server-linux-x64.tar.gz <expected_sha256>

# بازگشت دستی به نسخه قبلی
sudo /opt/nr/bin/update-server.sh --rollback
```

## ساخت فایل نصبی کاربر و مدیر (ویندوز)

> پیش‌نیاز بیلد ویندوز: نصب `rustup` و **Visual Studio C++ Build Tools** (`link.exe`).
> نصب سریع با winget:
> ```powershell
> winget install Microsoft.VisualStudio.2022.BuildTools --override "--add Microsoft.VisualStudio.Workload.VCTools --includeRecommended --passive"
> ```

سپس اجرای یک دستور:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1 -Version 0.1.0
```

خروجی در پوشه `dist/`:
- `NR-User-Setup-0.1.0.exe` (نصاب مستقل نسخه کاربر با بررسی SHA-256 داخلی)
- `NR-Admin-Setup-0.1.0.exe` (نصاب مستقل نسخه مدیر با بررسی SHA-256 داخلی)
- `SHA256SUMS.txt`

گزینه‌های نصاب:
```powershell
.\NR-User-Setup-0.1.0.exe --server-url https://rd.example.com --register-service
.\NR-Admin-Setup-0.1.0.exe --silent --server-url https://rd.example.com
.\NR-User-Setup-0.1.0.exe --uninstall
```

## به‌روزرسانی کلاینت‌ها (User و Admin)

```powershell
nr-service.exe --check-update
nr-service.exe --apply-update   # دانلود، کنترل SHA-256، بکاپ و جایگزینی اتمیک
nr-service.exe --rollback       # بازگشت به نسخه قبلی
```

همچنین Root Admin از تب **«به‌روزرسانی سرور و کلاینت»** در پنل وب می‌تواند نسخه‌های جدید را ثبت کرده و حداقل نسخه مجاز (`min_supported_version`) را اعمال کند.

## بیلد خودکار با GitHub Actions

فایل [.github/workflows/release.yml](.github/workflows/release.yml) با زدن تگ `v*` به‌صورت خودکار بسته سرور لینوکس (`nr-server-linux-x64.tar.gz`) و نصاب‌های ویندوز (`NR-User-Setup-*.exe` و `NR-Admin-Setup-*.exe`) را تولید و آپلود می‌کند.

## مستندات فنی

- [01-architecture.md](docs/01-architecture.md)
- [02-security-and-auth.md](docs/02-security-and-auth.md)
- [03-protocol-and-crypto.md](docs/03-protocol-and-crypto.md)
- [04-database-design.md](docs/04-database-design.md)
- [05-api-spec.md](docs/05-api-spec.md) و [openapi.yaml](docs/openapi.yaml)
- [06-roadmap-and-mvp.md](docs/06-roadmap-and-mvp.md)

## ساختار Crateها (Pure Rust — Zero External Dependencies)

| Crate | توضیح |
|---|---|
| `nr-crypto` | SHA-256, HMAC-SHA256, PBKDF2-SHA256, ChaCha20-Poly1305 (RFC 8439), TOTP (RFC 6238), JWT, OS CSPRNG |
| `nr-proto` | پارسر/سازنده JSON با پشتیبانی کامل فارسی/UTF-8، شناسه ۱۲ رقمی، فریم باینری Relay، امضای تیکت |
| `nr-core` | کنترل سهمیه، کیفیت تطبیقی، SemVer، سرور/کلاینت HTTP/1.1 و WebSocket (RFC 6455) |
| `nr-server` | سرور مرکزی با REST API کامل، قفل ۳ تلاش/۳ ساعت، WebSocket Signaling، پنل وب فارسی داخلی و مرکز آپدیت |
| `nr-relay` | سرور Relay دانش‌صفر با اعتبارسنجی تیکت و ارسال heartbeat امضاشده |
| `nr-service` | سرویس ویندوز + موتور به‌روزرسانی و Rollback کلاینت |
| `nr-agent` | عامل دسکتاپ ویندوز (Win32 `GetSystemMetrics` و GDI screen capture) |
| `nr-client` | کلاینت دسکتاپ مستقل برای دو حالت `user` و `admin` |
| `nr-installer` | سازنده و اجراکننده نصاب خودبازشونده تک‌فایلی `NR-User-Setup.exe` و `NR-Admin-Setup.exe` |
