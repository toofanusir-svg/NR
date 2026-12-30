//! Embedded standalone Persian RTL Web Admin Panel served straight from `nr-server`.

pub const ADMIN_PANEL_HTML: &str = r##"<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width,initial-scale=1.0" />
<title>NR — پنل مدیریت مرکزی</title>
<style>
  :root { --bg:#0b1220; --card:#131d31; --border:#24334d; --text:#e6edf7; --muted:#93a4be; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --err:#ef4444; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: system-ui, -apple-system, Tahoma, sans-serif; background:var(--bg); color:var(--text); }
  .wrap { max-width:1180px; margin:0 auto; padding:24px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:16px; }
  .row { display:flex; gap:12px; flex-wrap:wrap; align-items:center; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; }
  .stat { background:#0e1729; border:1px solid var(--border); border-radius:10px; padding:14px; }
  .stat b { display:block; font-size:24px; color:var(--accent); margin-top:4px; }
  input, select, button { font-family:inherit; border-radius:8px; border:1px solid var(--border); padding:9px 12px; background:#0e1729; color:var(--text); }
  button { background:var(--accent); color:#062033; font-weight:700; border:none; cursor:pointer; }
  button.sec { background:#1e2d47; color:var(--text); border:1px solid var(--border); }
  button.danger { background:var(--err); color:#fff; }
  table { width:100%; border-collapse:collapse; margin-top:10px; font-size:14px; }
  th, td { text-align:right; padding:10px; border-bottom:1px solid var(--border); }
  .tabs button { background:#162238; color:var(--text); margin-left:6px; }
  .tabs button.active { background:var(--accent); color:#062033; }
  .badge { padding:2px 8px; border-radius:999px; font-size:12px; background:#1e2d47; }
  .badge.ok { background:#14532d; color:#86efac; }
  .badge.err { background:#7f1d1d; color:#fca5a5; }
  .hidden { display:none !important; }
  #toast { position:fixed; bottom:20px; left:20px; background:#162238; border:1px solid var(--accent); padding:10px 16px; border-radius:10px; display:none; }
  code { direction:ltr; display:inline-block; background:#0b1220; padding:2px 6px; border-radius:6px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="row" style="justify-content:space-between;margin-bottom:16px">
    <div>
      <h1 style="margin:0">سامانه ریموت دسکتاپ NR</h1>
      <div style="color:var(--muted);font-size:13px">پنل مدیریت سلسله‌مراتبی • آپدیت سرور و کلاینت • مانیتورینگ زنده</div>
    </div>
    <div id="userBar" class="hidden row">
      <span id="whoami" class="badge"></span>
      <button class="sec" onclick="logout()">خروج</button>
    </div>
  </div>

  <div id="loginBox" class="card" style="max-width:440px;margin:60px auto">
    <h2 style="margin-top:0">ورود به پنل مدیریت</h2>
    <div style="display:grid;gap:10px">
      <input id="loginEmail" placeholder="ایمیل (مثلاً root@nr.local)" />
      <input id="loginPass" type="password" placeholder="رمز عبور" />
      <input id="loginTotp" placeholder="کد TOTP (در صورت فعال‌بودن)" />
      <button onclick="login()">ورود امن</button>
      <button class="sec" onclick="document.getElementById('verifyBox').classList.toggle('hidden')">تأیید ایمیل با کد ۶ رقمی</button>
      <div id="verifyBox" class="hidden" style="display:grid;gap:8px;padding-top:10px;border-top:1px solid var(--border)">
        <input id="verEmail" type="email" placeholder="ایمیل ثبت‌نام‌شده" />
        <input id="verCode" placeholder="کد ۶ رقمی دریافت‌شده در ایمیل" maxlength="6" style="direction:ltr" />
        <button class="sec" onclick="verifyEmailWeb()">تأیید ایمیل و دریافت شناسه ۱۲ رقمی</button>
        <div id="verOut" style="font-size:13px"></div>
      </div>
      <div id="loginErr" style="color:var(--err);font-size:13px"></div>
      <div id="loginDownloads" style="margin-top:8px;padding-top:10px;border-top:1px solid var(--border);font-size:13px"></div>
    </div>
  </div>

  <div id="app" class="hidden">
    <div class="card tabs">
      <button id="nav-overview" class="active" onclick="showTab('overview',this)">داشبورد</button>
      <button id="nav-resellers" class="hidden" onclick="showTab('resellers',this)">ریسلرها</button>
      <button id="nav-admins" class="hidden" onclick="showTab('admins',this)">مدیران</button>
      <button id="nav-users" class="hidden" onclick="showTab('users',this)">کاربران و شناسه‌ها</button>
      <button id="nav-updates" class="hidden" onclick="showTab('updates',this)">به‌روزرسانی سرور و کلاینت</button>
      <button id="nav-audit" class="hidden" onclick="showTab('audit',this)">لاگ امنیتی و IPهای بن‌شده</button>
      <button id="nav-profile" onclick="showTab('profile',this)">پروفایل</button>
    </div>

    <div id="tab-overview" class="card">
      <div class="grid" id="statsGrid"></div>
      <div id="appDownloadsBox" class="stat" style="margin-top:14px">
        <strong>دانلود نرم‌افزار مربوطه (ویندوز)</strong>
        <div id="appDownloadsList" class="row" style="margin-top:10px"></div>
      </div>
    </div>

    <div id="tab-resellers" class="card hidden">
      <h3>مدیریت ریسلرها</h3>
      <div class="row">
        <input id="rName" placeholder="نام ریسلر" />
        <input id="rEmail" placeholder="ایمیل" />
        <input id="rPass" type="password" placeholder="رمز (حداقل ۱۰ کاراکتر)" />
        <input id="rMaxA" type="number" value="5" style="width:90px" title="حداکثر مدیران" />
        <input id="rMaxL" type="number" value="100" style="width:90px" title="کاربران زنده" />
        <input id="rMaxS" type="number" value="20" style="width:90px" title="نشست هم‌زمان" />
        <button id="btnCreateReseller" onclick="createReseller()">ایجاد ریسلر</button>
      </div>
      <div id="rCodeOut" style="margin-top:8px;color:var(--ok)"></div>
      <table><thead><tr><th>نام</th><th>شناسه</th><th>ایمیل</th><th>مدیران</th><th>زنده</th><th>نشست</th><th>وضعیت</th><th>عملیات</th></tr></thead><tbody id="resellersBody"></tbody></table>
    </div>

    <div id="tab-admins" class="card hidden">
      <h3>مدیریت مدیران</h3>
      <div class="row">
        <input id="aResId" list="resellerOptions" placeholder="نام یا شناسه ریسلر (یا root برای مدیر ارشد)" style="min-width:260px" />
        <datalist id="resellerOptions"></datalist>
        <input id="aName" placeholder="نام مدیر" />
        <input id="aEmail" placeholder="ایمیل" />
        <input id="aPass" type="password" placeholder="رمز (حداقل ۱۰ کاراکتر)" />
        <input id="aMaxL" type="number" value="20" style="width:90px" />
        <input id="aMaxS" type="number" value="5" style="width:90px" />
        <button id="btnCreateAdmin" onclick="createAdmin()">ایجاد مدیر</button>
      </div>
      <div id="aCodeOut" style="margin-top:8px;color:var(--ok)"></div>
      <table><thead><tr><th>نام</th><th>شناسه</th><th>ریسلر</th><th>ایمیل</th><th>زنده</th><th>نشست</th><th>فایل</th><th>وضعیت</th><th>عملیات</th></tr></thead><tbody id="adminsBody"></tbody></table>
    </div>

    <div id="tab-users" class="card hidden">
      <div class="row" style="justify-content:space-between">
        <h3 style="margin:0">کاربران و شناسه‌های ۱۲ رقمی</h3>
        <div class="row">
          <span id="usersCountBadge" class="badge">آنلاین: 0 / کل: 0</span>
          <button id="btnFilterAll" class="sec" onclick="setUsersFilter('all')">همه</button>
          <button id="btnFilterLive" class="sec" onclick="setUsersFilter('live')">فقط آنلاین</button>
          <button class="sec" onclick="loadUsers(true)">تازه‌سازی</button>
        </div>
      </div>
      <div id="createUserForm" class="row" style="margin-top:12px">
        <input id="uAdminId" list="adminOptions" placeholder="نام یا شناسه مدیر (یا root برای مدیر ارشد)" style="min-width:260px" />
        <datalist id="adminOptions"></datalist>
        <input id="uName" placeholder="نام کاربر" />
        <input id="uEmail" placeholder="ایمیل" />
        <input id="uPass" type="password" placeholder="رمز (حداقل ۱۰ کاراکتر)" />
        <button id="btnCreateUser" onclick="createUser()">ایجاد کاربر</button>
      </div>
      <div id="uCodeOut" style="margin-top:8px;color:var(--ok)"></div>
      <table><thead><tr><th>نام</th><th>ایمیل</th><th>شناسه ۱۲ رقمی</th><th>وضعیت اتصال</th><th>مدیر</th><th>فعال</th><th>عملیات</th></tr></thead><tbody id="usersBody"></tbody></table>
    </div>

    <div id="tab-updates" class="card hidden">
      <h3>مرکز انتشار و به‌روزرسانی (سرور و کلاینت)</h3>
      <div class="stat" style="margin-bottom:14px">
        <div class="row" style="justify-content:space-between">
          <div>
            <strong>وضعیت آپدیت سرور</strong>
            <div id="serverVerLine" style="color:var(--muted);font-size:13px;margin-top:4px">نسخه فعلی: —</div>
          </div>
          <div class="row">
            <button class="sec" onclick="checkServerUpdate()">بررسی آپدیت سرور</button>
            <button id="btnApplyUpdate" class="hidden" onclick="applyServerUpdate()">نصب آپدیت جدید</button>
          </div>
        </div>
        <div id="serverUpdateBox" style="margin-top:10px;font-size:13px;color:var(--muted)"></div>
      </div>
      <div class="row" style="margin-bottom:10px">
        <input id="uFileInput" type="file" accept=".exe,.zip,.tar.gz,.msi" />
        <button class="sec" id="btnUploadRelease" onclick="uploadReleaseFile()">آپلود فایل نصاب به سرور</button>
        <button id="btnFetchGhClients" onclick="fetchGithubClients()">دریافت کلاینت‌ها از GitHub (و حذف قبلی‌ها)</button>
        <span id="uUploadOut" style="font-size:13px;color:var(--muted)"></span>
      </div>
      <div class="row">
        <select id="uTarget"><option value="client">کلاینت (User/Admin)</option><option value="server">سرور مرکزی</option></select>
        <input id="uPlat" value="windows-x64" style="width:130px" />
        <input id="uVer" placeholder="مثلاً 0.2.0" style="width:110px" />
        <input id="uFile" placeholder="نام فایل در پوشه releases" />
        <input id="uSha" placeholder="SHA-256" />
        <button onclick="publishRelease()">ثبت نسخه جدید</button>
      </div>
      <table><thead><tr><th>هدف</th><th>پلتفرم</th><th>نسخه</th><th>مسیر دانلود</th><th>اجباری</th></tr></thead><tbody id="releasesBody"></tbody></table>
    </div>

    <div id="tab-audit" class="card hidden">
      <h3>IPها و حساب‌های مسدودشده (Ban)</h3>
      <div class="row" style="margin-bottom:10px">
        <input id="unbanInput" placeholder="IP یا ایمیل یا شناسه بن" style="min-width:240px;direction:ltr" />
        <button class="sec" onclick="unbanTarget(document.getElementById('unbanInput').value)">رفع بن</button>
        <button class="danger" onclick="unbanTarget('all')">رفع بن همه</button>
        <button class="sec" onclick="loadAudit()">تازه‌سازی</button>
      </div>
      <table><thead><tr><th>IP</th><th>ایمیل / شناسه</th><th>تلاش ناموفق</th><th>وضعیت</th><th>عملیات</th></tr></thead><tbody id="bansBody"></tbody></table>
      <h3 style="margin-top:20px">رویدادهای ممیزی و امنیت</h3>
      <table><thead><tr><th>زمان</th><th>نقش</th><th>عملیات</th><th>هدف</th><th>IP</th></tr></thead><tbody id="auditBody"></tbody></table>
    </div>

    <div id="tab-profile" class="card hidden">
      <h3>پروفایل کاربری</h3>
      <div id="profileMeta" class="stat" style="margin-bottom:14px"></div>
      <div class="row">
        <input id="pName" placeholder="نام کامل" />
        <input id="pPhone" placeholder="شماره تلفن" style="direction:ltr" />
        <input id="pTelegram" placeholder="آیدی تلگرام" style="direction:ltr" />
        <select id="pMfa">
          <option value="email">MFA: ایمیل</option>
          <option value="phone">MFA: پیامک</option>
          <option value="telegram">MFA: تلگرام</option>
          <option value="totp">MFA: اپلیکیشن TOTP</option>
        </select>
        <button onclick="saveProfile()">ذخیره پروفایل</button>
      </div>
      <h3 style="margin-top:20px">تغییر رمز عبور</h3>
      <div class="row">
        <input id="pwCur" type="password" placeholder="رمز فعلی" />
        <input id="pwNew" type="password" placeholder="رمز جدید (حداقل ۱۰ کاراکتر)" />
        <input id="pwTotp" placeholder="کد TOTP (در صورت فعال‌بودن)" />
        <button class="sec" onclick="changePassword()">تغییر رمز عبور</button>
      </div>
      <div id="profileOut" style="margin-top:10px;font-size:13px"></div>
    </div>
  </div>
</div>
<div id="entityModal" class="hidden" style="position:fixed;inset:0;background:rgba(4,8,18,.82);z-index:999;display:flex;align-items:center;justify-content:center;padding:16px">
  <div class="card" style="width:100%;max-width:560px;max-height:90vh;overflow:auto;margin:0">
    <div class="row" style="justify-content:space-between;margin-bottom:10px">
      <h3 id="entityModalTitle" style="margin:0">پروفایل</h3>
      <button class="sec" onclick="closeEntityModal()">بستن</button>
    </div>
    <div id="entityModalBody"></div>
  </div>
</div>
<div id="toast"></div>
<script>
let TOKEN = localStorage.getItem('nr_token') || '';
let ME_ROLE = '';
let ACTIVE_TAB = 'overview';
let USERS_FILTER = 'all';
let CACHE = { resellers: [], admins: [], users: [], releases: [], audit: [] };
let SEQ = { overview: 0, resellers: 0, admins: 0, users: 0, updates: 0, audit: 0 };
let LAST_UPDATE_INFO = null;
let UPDATE_POLL = null;
const ROLE_TABS = {
  root_admin: ['overview','resellers','admins','users','updates','audit','profile'],
  reseller: ['overview','admins','users','profile'],
  admin: ['overview','users','profile'],
  user: ['overview','profile']
};
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const toast = (m) => { const t=document.getElementById('toast'); t.textContent=m; t.style.display='block'; setTimeout(()=>t.style.display='none',3500); };
async function api(path, opts={}) {
  const headers = {'Content-Type':'application/json', ...(opts.headers||{})};
  if (TOKEN) headers['Authorization'] = 'Bearer ' + TOKEN;
  const res = await fetch(path, {cache:'no-store', ...opts, headers});
  if (res.status === 204) return null;
  const data = await res.json().catch(()=>({}));
  if (!res.ok) throw new Error((data.error && data.error.message) || ('HTTP ' + res.status));
  return data;
}
function allowedTabs() { return ROLE_TABS[ME_ROLE] || ['overview']; }
function applyRoleUI() {
  const allowed = allowedTabs();
  ['overview','resellers','admins','users','updates','audit','profile'].forEach(t => {
    const nav = document.getElementById('nav-' + t);
    if (nav) nav.classList.toggle('hidden', !allowed.includes(t));
  });
  document.getElementById('aResId').classList.toggle('hidden', ME_ROLE !== 'root_admin');
  document.getElementById('uAdminId').classList.toggle('hidden', ME_ROLE === 'admin');
  document.getElementById('createUserForm').classList.toggle('hidden', !['root_admin','reseller','admin'].includes(ME_ROLE));
  if (!allowed.includes(ACTIVE_TAB)) {
    ACTIVE_TAB = 'overview';
    showTab('overview', document.getElementById('nav-overview'));
  }
}
async function login() {
  document.getElementById('loginErr').textContent = '';
  try {
    const d = await api('/api/v1/auth/login', {method:'POST', body:JSON.stringify({
      identifier: document.getElementById('loginEmail').value,
      password: document.getElementById('loginPass').value,
      totp_code: document.getElementById('loginTotp').value,
      device_fingerprint: 'web-panel'
    })});
    TOKEN = d.access_token; localStorage.setItem('nr_token', TOKEN);
    await boot();
  } catch (e) { document.getElementById('loginErr').textContent = e.message; }
}
function logout() { TOKEN=''; localStorage.removeItem('nr_token'); location.reload(); }
function showTab(name, btn) {
  if (!allowedTabs().includes(name)) return;
  ACTIVE_TAB = name;
  document.querySelectorAll('[id^="tab-"]').forEach(el=>el.classList.add('hidden'));
  document.getElementById('tab-'+name).classList.remove('hidden');
  document.querySelectorAll('.tabs button').forEach(b=>b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  loadTab(name);
}
async function boot() {
  try {
    const me = await api('/api/v1/me');
    ME_ROLE = me.role || 'user';
    document.getElementById('loginBox').classList.add('hidden');
    document.getElementById('app').classList.remove('hidden');
    document.getElementById('userBar').classList.remove('hidden');
    document.getElementById('whoami').textContent = me.full_name + ' (' + me.role + ')';
    applyRoleUI();
    await loadTab(ACTIVE_TAB);
  } catch { TOKEN=''; localStorage.removeItem('nr_token'); }
}
function renderStats(s) {
  let cards = '';
  if (ME_ROLE === 'root_admin') {
    cards = `
      <div class="stat">نسخه سرور<b>${esc(s.server_version)}</b><div style="color:var(--muted);font-size:12px">commit: <code>${esc(s.server_commit||'unknown')}</code></div></div>
      <div class="stat">ریسلرها<b>${s.resellers_count??0}</b></div>
      <div class="stat">مدیران<b>${s.admins_count??0}</b></div>
      <div class="stat">کل کاربران<b>${s.users_count??0}</b></div>
      <div class="stat">کاربران آنلاین<b>${s.live_users_count??0}</b></div>
      <div class="stat">نشست فعال<b>${s.active_sessions_count??0}</b></div>
      <div class="stat">سرورهای Relay<b>${s.relays_count??0}</b></div>
      <div class="stat">نسخه‌های منتشرشده<b>${s.releases_count??0}</b></div>`;
    document.getElementById('serverVerLine').innerHTML = 'نسخه فعلی: <code>' + esc(s.server_version) + '</code> • کامیت: <code>' + esc(s.server_commit||'unknown') + '</code>';
  } else if (ME_ROLE === 'reseller') {
    cards = `
      <div class="stat">ریسلر<b style="font-size:18px">${esc(s.reseller_name||'')}</b></div>
      <div class="stat">مدیران من<b>${s.used_admins??0}/${s.max_admins??0}</b></div>
      <div class="stat">کل کاربران زیرمجموعه<b>${s.users_count??0}</b></div>
      <div class="stat">کاربران آنلاین من<b>${s.live_users_count??0}</b></div>
      <div class="stat">سهمیه کاربران زنده<b>${s.allocated_live??0}/${s.max_live_users??0}</b></div>
      <div class="stat">نشست فعال<b>${s.active_sessions_count??0}</b><div style="color:var(--muted);font-size:12px">سهمیه: ${s.allocated_sessions??0}/${s.max_concurrent_sessions??0}</div></div>`;
  } else if (ME_ROLE === 'admin') {
    cards = `
      <div class="stat">مدیر<b style="font-size:18px">${esc(s.admin_name||'')}</b></div>
      <div class="stat">ریسلر من<b style="font-size:18px">${esc(s.reseller_name||'')}</b></div>
      <div class="stat">کاربران من<b>${s.users_count??0}</b></div>
      <div class="stat">کاربران آنلاین من<b>${s.live_users_count??0}/${s.max_live_users??0}</b></div>
      <div class="stat">نشست فعال من<b>${s.active_sessions_count??0}/${s.max_concurrent_sessions??0}</b></div>
      <div class="stat">انتقال فایل<b style="font-size:18px">${s.allow_file_transfer?'مجاز':'بسته'}</b></div>`;
  } else {
    cards = `
      <div class="stat">شناسه ۱۲ رقمی<b><code>${esc(s.public_id||'—')}</code></b></div>
      <div class="stat">وضعیت اتصال<b>${s.presence==='live'?'آنلاین (Live)':'آفلاین'}</b></div>
      <div class="stat">مدیر<b style="font-size:18px">${esc(s.admin_name||'—')}</b></div>`;
  }
  document.getElementById('statsGrid').innerHTML = cards;
}
function renderResellers() {
  const items = CACHE.resellers;
  document.getElementById('resellersBody').innerHTML = items.map(x=>`<tr><td>${esc(x.display_name)}</td><td><code title="${esc(x.id)}">${esc((x.id||'').slice(0,8))}</code></td><td>${esc(x.email)}</td><td>${x.used_admins||0}/${x.max_admins}</td><td>${x.allocated_live||0}/${x.max_live_users}</td><td>${x.allocated_sessions||0}/${x.max_concurrent_sessions}</td><td><span class="badge ${x.is_active?'ok':'err'}">${x.is_active?'فعال':'غیرفعال'}</span></td><td class="row" style="gap:4px"><button class="sec" onclick="openProfile('reseller','${esc(x.id)}')">پروفایل</button><button class="sec" onclick="openEdit('reseller','${esc(x.id)}')">ویرایش</button><button class="danger" onclick="deleteEntity('reseller','${esc(x.id)}','${esc(x.display_name)}')">حذف</button></td></tr>`).join('') || '<tr><td colspan="8" style="color:var(--muted)">موردی ثبت نشده است</td></tr>';
  document.getElementById('resellerOptions').innerHTML = (ME_ROLE === 'root_admin' ? '<option value="root">مدیر ارشد (root)</option>' : '') + items.map(x=>`<option value="${esc(x.display_name)}">${esc(x.email)}</option>`).join('');
}
function renderAdmins() {
  const items = CACHE.admins;
  document.getElementById('adminsBody').innerHTML = items.map(x=>`<tr><td>${esc(x.display_name)}</td><td><code title="${esc(x.id)}">${esc((x.id||'').slice(0,8))}</code></td><td>${esc(x.reseller_name || (x.reseller_id==='root'?'مدیر ارشد (root)':x.reseller_id))}</td><td>${esc(x.email)}</td><td>${x.max_live_users}</td><td>${x.max_concurrent_sessions}</td><td>${x.allow_file_transfer?'مجاز':'بسته'}</td><td><span class="badge ${x.is_active?'ok':'err'}">${x.is_active?'فعال':'غیرفعال'}</span></td><td class="row" style="gap:4px"><button class="sec" onclick="openProfile('admin','${esc(x.id)}')">پروفایل</button><button class="sec" onclick="openEdit('admin','${esc(x.id)}')">ویرایش</button><button class="danger" onclick="deleteEntity('admin','${esc(x.id)}','${esc(x.display_name)}')">حذف</button></td></tr>`).join('') || '<tr><td colspan="9" style="color:var(--muted)">موردی ثبت نشده است</td></tr>';
  document.getElementById('adminOptions').innerHTML = (ME_ROLE === 'root_admin' ? '<option value="root">مدیر ارشد (root)</option>' : '') + items.map(x=>`<option value="${esc(x.display_name)}">${esc(x.email)}</option>`).join('');
}
function renderUsers() {
  const all = CACHE.users;
  const liveCount = all.filter(x => x.presence === 'live').length;
  document.getElementById('usersCountBadge').textContent = 'آنلاین: ' + liveCount + ' / کل: ' + all.length;
  document.getElementById('btnFilterAll').style.borderColor = USERS_FILTER === 'all' ? 'var(--accent)' : 'var(--border)';
  document.getElementById('btnFilterLive').style.borderColor = USERS_FILTER === 'live' ? 'var(--ok)' : 'var(--border)';
  const shown = USERS_FILTER === 'live' ? all.filter(x => x.presence === 'live') : all;
  document.getElementById('usersBody').innerHTML = shown.map(x=>`<tr><td>${esc(x.full_name||'')}</td><td>${esc(x.email||'')}</td><td><code>${esc(x.public_id)}</code></td><td><span class="badge ${x.presence==='live'?'ok':''}">${x.presence==='live'?'آنلاین':'آفلاین'}</span></td><td>${esc(x.admin_name || (x.admin_id==='root'?'مدیر ارشد (root)':(x.admin_id||'').slice(0,8)))}</td><td>${x.is_active?'بله':'خیر'}</td><td class="row" style="gap:4px"><button class="sec" onclick="openProfile('user','${esc(x.id)}')">پروفایل</button><button class="sec" onclick="openEdit('user','${esc(x.id)}')">ویرایش</button><button class="danger" onclick="deleteEntity('user','${esc(x.id)}','${esc(x.full_name||x.public_id)}')">حذف</button></td></tr>`).join('') || '<tr><td colspan="7" style="color:var(--muted)">کاربری یافت نشد</td></tr>';
}
function closeEntityModal() { document.getElementById('entityModal').classList.add('hidden'); }
function entityUrl(kind, id) {
  return '/api/v1/' + (kind === 'reseller' ? 'resellers' : kind === 'admin' ? 'admins' : 'users') + '/' + encodeURIComponent(id);
}
async function openProfile(kind, id) {
  try {
    const d = await api(entityUrl(kind, id));
    const title = kind === 'reseller' ? 'پروفایل ریسلر' : kind === 'admin' ? 'پروفایل مدیر' : 'پروفایل کاربر';
    document.getElementById('entityModalTitle').textContent = title;
    const rows = [
      ['شناسه', '<code>' + esc(d.id) + '</code>'],
      ['نام', esc(d.display_name || d.full_name || '—')],
      ['ایمیل', '<code>' + esc(d.email || '—') + '</code>'],
      ['وضعیت', d.is_active ? '<span class="badge ok">فعال</span>' : '<span class="badge err">غیرفعال</span>'],
    ];
    if (d.phone) rows.push(['تلفن', '<code>' + esc(d.phone) + '</code>']);
    if (d.telegram) rows.push(['تلگرام', '<code>' + esc(d.telegram) + '</code>']);
    if (kind === 'reseller') {
      rows.push(['مدیران فعال/سقف', (d.used_admins||0) + ' / ' + (d.max_admins||0)]);
      rows.push(['کاربران زیرمجموعه', d.users_count || 0]);
      rows.push(['سهمیه زنده', (d.allocated_live||0) + ' / ' + (d.max_live_users||0)]);
      rows.push(['سهمیه نشست', (d.allocated_sessions||0) + ' / ' + (d.max_concurrent_sessions||0)]);
    } else if (kind === 'admin') {
      rows.push(['ریسلر بالادستی', esc(d.reseller_name || d.reseller_id)]);
      rows.push(['کاربران من / آنلاین', (d.users_count||0) + ' / ' + (d.live_users_count||0)]);
      rows.push(['سقف کاربران زنده', d.max_live_users || 0]);
      rows.push(['سقف نشست هم‌زمان', d.max_concurrent_sessions || 0]);
      rows.push(['انتقال فایل', d.allow_file_transfer ? 'مجاز' : 'بسته']);
      rows.push(['کلیپ‌بورد', d.allow_clipboard ? 'مجاز' : 'بسته']);
    } else {
      rows.push(['شناسه ۱۲ رقمی', '<code>' + esc(d.public_id) + '</code>']);
      rows.push(['وضعیت اتصال', d.presence === 'live' ? '<span class="badge ok">آنلاین</span>' : 'آفلاین']);
      rows.push(['نوع', d.is_guest ? 'مهمان (بدون ورود)' : 'ثبت‌شده']);
      rows.push(['مدیر', esc(d.admin_name || d.admin_id)]);
      rows.push(['ریسلر', esc(d.reseller_name || d.reseller_id)]);
      if (d.last_ip) rows.push(['آخرین IP', '<code>' + esc(d.last_ip) + '</code>']);
    }
    const rotateBtn = (kind === 'reseller' || kind === 'admin')
      ? `<button class="sec" onclick="rotateEntityCode('${kind}','${esc(d.id)}')">صدور کد امنیتی جدید</button>` : '';
    document.getElementById('entityModalBody').innerHTML =
      '<table>' + rows.map(([k,v]) => `<tr><th style="width:160px;color:var(--muted)">${k}</th><td>${v}</td></tr>`).join('') + '</table>' +
      '<div id="modalCodeOut" style="margin-top:8px;color:var(--ok)"></div>' +
      `<div class="row" style="margin-top:14px"><button onclick="openEdit('${kind}','${esc(d.id)}')">ویرایش</button>${rotateBtn}<button class="danger" onclick="deleteEntity('${kind}','${esc(d.id)}','${esc(d.display_name||d.full_name||d.public_id)}',true)">حذف</button></div>`;
    document.getElementById('entityModal').classList.remove('hidden');
  } catch (e) { toast(e.message); }
}
async function rotateEntityCode(kind, id) {
  try {
    const d = await api(entityUrl(kind, id) + '/rotate-code', { method: 'POST' });
    document.getElementById('modalCodeOut').innerHTML = 'کد امنیتی جدید (یک‌بارمصرف): <code>' + esc(d.security_code_once) + '</code>';
    toast('کد امنیتی جدید صادر شد');
  } catch (e) { toast(e.message); }
}
async function openEdit(kind, id) {
  try {
    const d = await api(entityUrl(kind, id));
    const title = kind === 'reseller' ? 'ویرایش ریسلر' : kind === 'admin' ? 'ویرایش مدیر' : 'ویرایش کاربر';
    document.getElementById('entityModalTitle').textContent = title;
    let fields = `<div style="display:grid;gap:10px">`;
    if (kind === 'reseller') {
      fields += `<label class="muted">نام ریسلر</label><input id="edName" value="${esc(d.display_name||'')}" />`;
      fields += `<label class="muted">سقف مدیران</label><input id="edMaxA" type="number" value="${d.max_admins||5}" />`;
      fields += `<label class="muted">سقف کاربران زنده</label><input id="edMaxL" type="number" value="${d.max_live_users||100}" />`;
      fields += `<label class="muted">سقف نشست هم‌زمان</label><input id="edMaxS" type="number" value="${d.max_concurrent_sessions||20}" />`;
    } else if (kind === 'admin') {
      fields += `<label class="muted">نام مدیر</label><input id="edName" value="${esc(d.display_name||'')}" />`;
      fields += `<label class="muted">سقف کاربران زنده</label><input id="edMaxL" type="number" value="${d.max_live_users||20}" />`;
      fields += `<label class="muted">سقف نشست هم‌زمان</label><input id="edMaxS" type="number" value="${d.max_concurrent_sessions||5}" />`;
      fields += `<label><input id="edFile" type="checkbox" ${d.allow_file_transfer?'checked':''}/> اجازه انتقال فایل</label>`;
      fields += `<label><input id="edClip" type="checkbox" ${d.allow_clipboard?'checked':''}/> اجازه کلیپ‌بورد</label>`;
      fields += `<label class="muted">رمز جدید (اختیاری، حداقل ۱۰ کاراکتر)</label><input id="edPass" type="password" placeholder="در صورت خالی ماندن تغییر نمی‌کند" />`;
    } else {
      fields += `<label class="muted">نام کاربر</label><input id="edName" value="${esc(d.full_name||'')}" />`;
      if (['root_admin','reseller'].includes(ME_ROLE)) {
        fields += `<label class="muted">مدیر (نام، شناسه یا root)</label><input id="edAdmin" list="adminOptions" value="${esc(d.admin_name||d.admin_id||'')}" />`;
      }
      fields += `<label class="muted">تلفن</label><input id="edPhone" value="${esc(d.phone||'')}" style="direction:ltr" />`;
      fields += `<label class="muted">تلگرام</label><input id="edTg" value="${esc(d.telegram||'')}" style="direction:ltr" />`;
      if (!d.is_guest) {
        fields += `<label class="muted">رمز جدید (اختیاری، حداقل ۱۰ کاراکتر)</label><input id="edPass" type="password" placeholder="در صورت خالی ماندن تغییر نمی‌کند" />`;
      }
    }
    fields += `<label><input id="edActive" type="checkbox" ${d.is_active?'checked':''}/> فعال</label>`;
    fields += `<button onclick="saveEdit('${kind}','${esc(d.id)}')">ذخیره تغییرات</button></div>`;
    document.getElementById('entityModalBody').innerHTML = fields;
    document.getElementById('entityModal').classList.remove('hidden');
  } catch (e) { toast(e.message); }
}
async function saveEdit(kind, id) {
  try {
    const body = { is_active: document.getElementById('edActive').checked };
    if (kind === 'reseller') {
      body.display_name = document.getElementById('edName').value;
      body.max_admins = +document.getElementById('edMaxA').value;
      body.max_live_users = +document.getElementById('edMaxL').value;
      body.max_concurrent_sessions = +document.getElementById('edMaxS').value;
    } else if (kind === 'admin') {
      body.display_name = document.getElementById('edName').value;
      body.max_live_users = +document.getElementById('edMaxL').value;
      body.max_concurrent_sessions = +document.getElementById('edMaxS').value;
      body.allow_file_transfer = document.getElementById('edFile').checked;
      body.allow_clipboard = document.getElementById('edClip').checked;
      const pw = document.getElementById('edPass').value;
      if (pw) body.password = pw;
    } else {
      body.full_name = document.getElementById('edName').value;
      const admEl = document.getElementById('edAdmin');
      if (admEl) body.admin_id = admEl.value;
      body.phone = document.getElementById('edPhone').value;
      body.telegram = document.getElementById('edTg').value;
      const pwEl = document.getElementById('edPass');
      if (pwEl && pwEl.value) body.password = pwEl.value;
    }
    await api(entityUrl(kind, id), { method: 'PATCH', body: JSON.stringify(body) });
    toast('تغییرات ذخیره شد');
    closeEntityModal();
    await loadTab(ACTIVE_TAB);
  } catch (e) { toast(e.message); }
}
async function deleteEntity(kind, id, label, fromModal) {
  const msg = kind === 'reseller'
    ? 'ریسلر «' + label + '» حذف شود؟ (مدیران زیرمجموعه به root منتقل می‌شوند)'
    : kind === 'admin'
      ? 'مدیر «' + label + '» حذف شود؟ (کاربران زیرمجموعه به root منتقل می‌شوند)'
      : 'کاربر «' + label + '» حذف شود؟ (شناسه ۱۲ رقمی بازنشسته می‌شود)';
  if (!confirm(msg)) return;
  try {
    const suffix = kind === 'reseller' ? '?force=1' : '';
    await api(entityUrl(kind, id) + suffix, { method: 'DELETE' });
    toast('حذف انجام شد');
    if (fromModal) closeEntityModal();
    await loadTab(ACTIVE_TAB);
  } catch (e) { toast(e.message); }
}
function setUsersFilter(f) { USERS_FILTER = f; renderUsers(); }
async function loadOverview() {
  const seq = ++SEQ.overview;
  const [s] = await Promise.all([
    api('/api/v1/stats/overview'),
    loadAppDownloads()
  ]);
  if (seq === SEQ.overview) renderStats(s);
}
async function loadResellers() {
  if (ME_ROLE !== 'root_admin') return;
  const seq = ++SEQ.resellers;
  const r = await api('/api/v1/resellers');
  if (seq === SEQ.resellers) { CACHE.resellers = r.items || []; renderResellers(); }
}
async function loadAdmins() {
  if (!['root_admin','reseller'].includes(ME_ROLE)) return;
  const seq = ++SEQ.admins;
  const a = await api('/api/v1/admins');
  if (seq === SEQ.admins) { CACHE.admins = a.items || []; renderAdmins(); }
}
async function loadUsers() {
  if (!['root_admin','reseller','admin'].includes(ME_ROLE)) return;
  const seq = ++SEQ.users;
  const u = await api('/api/v1/users');
  if (seq === SEQ.users) { CACHE.users = u.items || []; renderUsers(); }
}
async function loadUpdates() {
  if (ME_ROLE !== 'root_admin') return;
  const seq = ++SEQ.updates;
  const [rel, st] = await Promise.all([
    api('/api/v1/updates/releases'),
    api('/api/v1/stats/overview')
  ]);
  if (seq !== SEQ.updates) return;
  CACHE.releases = rel.items || [];
  document.getElementById('releasesBody').innerHTML = CACHE.releases.map(x=>`<tr><td>${esc(x.target)}</td><td>${esc(x.platform)}</td><td><code>${esc(x.version)}</code></td><td><code>${esc(x.download_url)}</code></td><td>${x.is_mandatory?'بله':'خیر'}</td></tr>`).join('') || '<tr><td colspan="5" style="color:var(--muted)">نسخه‌ای ثبت نشده است</td></tr>';
  document.getElementById('serverVerLine').innerHTML = 'نسخه فعلی: <code>' + esc(st.server_version) + '</code> • کامیت: <code>' + esc(st.server_commit||'unknown') + '</code>';
  if (!UPDATE_POLL) loadServerUpdateStatus();
}
async function verifyEmailWeb() {
  const out = document.getElementById('verOut');
  out.style.color = 'var(--muted)'; out.textContent = 'در حال بررسی کد...';
  try {
    const d = await api('/api/v1/auth/verify-email', {method:'POST', body:JSON.stringify({
      email: document.getElementById('verEmail').value,
      code: document.getElementById('verCode').value
    })});
    out.style.color = 'var(--ok)';
    out.innerHTML = '✅ ' + esc(d.message) + (d.public_id ? ' — شناسه ۱۲ رقمی: <code>' + esc(d.public_id) + '</code>' : '');
    toast('ایمیل تأیید شد');
  } catch (e) { out.style.color = 'var(--err)'; out.textContent = e.message; }
}
async function loadProfile() {
  const me = await api('/api/v1/me');
  document.getElementById('profileMeta').innerHTML =
    'ایمیل: <code>' + esc(me.email) + '</code> • نقش: <span class="badge">' + esc(me.role) + '</span>' +
    (me.public_id ? ' • شناسه ۱۲ رقمی: <code>' + esc(me.public_id) + '</code>' : '');
  document.getElementById('pName').value = me.full_name || '';
  document.getElementById('pPhone').value = me.phone || '';
  document.getElementById('pTelegram').value = me.telegram || '';
  document.getElementById('pMfa').value = me.preferred_mfa_channel || 'email';
}
async function saveProfile() {
  const out = document.getElementById('profileOut');
  try {
    const me = await api('/api/v1/me', {method:'PATCH', body:JSON.stringify({
      full_name: pName.value, phone: pPhone.value, telegram: pTelegram.value, preferred_mfa_channel: pMfa.value
    })});
    document.getElementById('whoami').textContent = me.full_name + ' (' + me.role + ')';
    out.style.color = 'var(--ok)'; out.textContent = '✅ پروفایل ذخیره شد.';
    toast('پروفایل به‌روزرسانی شد');
  } catch (e) { out.style.color = 'var(--err)'; out.textContent = e.message; toast(e.message); }
}
async function changePassword() {
  const out = document.getElementById('profileOut');
  try {
    await api('/api/v1/me/change-password', {method:'POST', body:JSON.stringify({
      current_password: pwCur.value, new_password: pwNew.value, totp_code: pwTotp.value
    })});
    pwCur.value = ''; pwNew.value = ''; pwTotp.value = '';
    out.style.color = 'var(--ok)'; out.textContent = '✅ رمز عبور با موفقیت تغییر کرد.';
    toast('رمز عبور تغییر کرد');
  } catch (e) { out.style.color = 'var(--err)'; out.textContent = e.message; toast(e.message); }
}
async function unbanTarget(target) {
  if (!target || !target.trim()) { toast('IP یا ایمیل یا شناسه را وارد کنید.'); return; }
  try {
    const body = target === 'all' ? { all: true } : { target: target.trim() };
    const d = await api('/api/v1/security/bans/unban', {method:'POST', body:JSON.stringify(body)});
    toast('رفع بن انجام شد (' + (d.released_count || 0) + ' مورد)');
    document.getElementById('unbanInput').value = '';
    await loadAudit();
  } catch (e) { toast(e.message); }
}
async function loadAudit() {
  if (ME_ROLE !== 'root_admin') return;
  const seq = ++SEQ.audit;
  const [au, bn] = await Promise.all([
    api('/api/v1/audit-logs'),
    api('/api/v1/security/bans')
  ]);
  if (seq === SEQ.audit) {
    const nowSec = bn.server_time || Math.floor(Date.now()/1000);
    const bans = bn.items || [];
    document.getElementById('bansBody').innerHTML = bans.map(b => {
      const st = b.is_permanent ? '<span class="badge err">دائمی</span>' : ('<span class="badge">' + Math.max(0, (b.locked_until||0) - nowSec) + ' ثانیه باقی‌مانده</span>');
      return `<tr><td><code>${esc(b.ip||'-')}</code></td><td>${esc(b.identifier||'-')}</td><td>${b.failed_attempts||0}</td><td>${st}</td><td><button class="sec" onclick="unbanTarget('${esc(b.id)}')">رفع بن</button></td></tr>`;
    }).join('') || '<tr><td colspan="5" style="color:var(--muted)">هیچ IP یا حساب مسدودشده‌ای وجود ندارد</td></tr>';
    CACHE.audit = au.items || [];
    document.getElementById('auditBody').innerHTML = CACHE.audit.slice(0,40).map(x=>`<tr><td>${new Date(x.occurred_at*1000).toLocaleString('fa-IR')}</td><td>${esc(x.actor_role)}</td><td><code>${esc(x.action)}</code></td><td>${esc(x.target)}</td><td>${esc(x.ip)}</td></tr>`).join('') || '<tr><td colspan="5" style="color:var(--muted)">رویدادی ثبت نشده است</td></tr>';
  }
}
async function loadTab(tab) {
  try {
    if (tab === 'overview') await loadOverview();
    else if (tab === 'resellers') await loadResellers();
    else if (tab === 'admins') await Promise.all([loadAdmins(), ME_ROLE==='root_admin' ? loadResellers() : Promise.resolve()]);
    else if (tab === 'users') await Promise.all([loadUsers(), ['root_admin','reseller'].includes(ME_ROLE) ? loadAdmins() : Promise.resolve()]);
    else if (tab === 'updates') await loadUpdates();
    else if (tab === 'audit') await loadAudit();
    else if (tab === 'profile') await loadProfile();
  } catch (e) { toast(e.message); }
}
async function refresh() { await loadTab(ACTIVE_TAB); }
async function createReseller() {
  const btn = document.getElementById('btnCreateReseller');
  btn.disabled = true; btn.textContent = 'در حال ثبت...';
  try {
    const d = await api('/api/v1/resellers', {method:'POST', body:JSON.stringify({
      display_name: rName.value, email: rEmail.value, password: rPass.value,
      max_admins: +rMaxA.value, max_live_users: +rMaxL.value, max_concurrent_sessions: +rMaxS.value
    })});
    CACHE.resellers = [...CACHE.resellers.filter(x => x.id !== d.id), d];
    renderResellers();
    rCodeOut.innerHTML = 'کد امنیتی ریسلر (فقط همین یک‌بار نمایش داده می‌شود): <code>' + esc(d.security_code_once) + '</code>';
    rName.value = ''; rEmail.value = ''; rPass.value = '';
    toast('ریسلر ایجاد شد');
    loadResellers().catch(()=>{});
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; btn.textContent = 'ایجاد ریسلر'; }
}
async function createAdmin() {
  const btn = document.getElementById('btnCreateAdmin');
  btn.disabled = true; btn.textContent = 'در حال ثبت...';
  try {
    const d = await api('/api/v1/admins', {method:'POST', body:JSON.stringify({
      reseller_id: aResId.value, display_name: aName.value, email: aEmail.value, password: aPass.value,
      max_live_users: +aMaxL.value, max_concurrent_sessions: +aMaxS.value
    })});
    CACHE.admins = [...CACHE.admins.filter(x => x.id !== d.id), d];
    renderAdmins();
    aCodeOut.innerHTML = 'کد امنیتی مدیر (فقط همین یک‌بار نمایش داده می‌شود): <code>' + esc(d.security_code_once) + '</code>';
    aName.value = ''; aEmail.value = ''; aPass.value = '';
    toast('مدیر ایجاد شد');
    loadAdmins().catch(()=>{});
    if (ME_ROLE === 'root_admin') loadResellers().catch(()=>{});
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; btn.textContent = 'ایجاد مدیر'; }
}
async function createUser() {
  const btn = document.getElementById('btnCreateUser');
  btn.disabled = true; btn.textContent = 'در حال ثبت...';
  try {
    const d = await api('/api/v1/users', {method:'POST', body:JSON.stringify({
      admin_id: uAdminId.value, full_name: uName.value, email: uEmail.value, password: uPass.value
    })});
    CACHE.users = [...CACHE.users.filter(x => x.id !== d.id), d];
    renderUsers();
    uCodeOut.innerHTML = 'شناسه ۱۲ رقمی: <code>' + esc(d.public_id) + '</code> — کد امنیتی کاربر (فقط همین یک‌بار): <code>' + esc(d.security_code_once) + '</code>';
    uName.value = ''; uEmail.value = ''; uPass.value = '';
    toast('کاربر ایجاد شد');
    loadUsers().catch(()=>{});
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; btn.textContent = 'ایجاد کاربر'; }
}
async function publishRelease() {
  try {
    await api('/api/v1/updates/releases', {method:'POST', body:JSON.stringify({
      target: uTarget.value, platform: uPlat.value, version: uVer.value, filename: uFile.value, sha256: uSha.value
    })});
    toast('نسخه جدید ثبت شد'); refresh();
  } catch (e) { toast(e.message); }
}
function renderUpdateBox(html, color) {
  const box = document.getElementById('serverUpdateBox');
  box.style.color = color || 'var(--muted)';
  box.innerHTML = html;
}
async function loadServerUpdateStatus() {
  try {
    const st = await api('/api/v1/updates/server/status');
    if (st.state === 'queued' || st.state === 'updating') {
      document.getElementById('btnApplyUpdate').classList.add('hidden');
      renderUpdateBox('⏳ ' + esc(st.message || 'آپدیت در حال انجام است...'), 'var(--warn)');
      startUpdatePolling();
    } else if (st.state === 'succeeded' && st.message) {
      renderUpdateBox('✅ ' + esc(st.message), 'var(--ok)');
    } else if (st.state === 'failed' && st.message) {
      renderUpdateBox('❌ ' + esc(st.message), 'var(--err)');
    }
  } catch {}
}
function startUpdatePolling() {
  if (UPDATE_POLL) return;
  UPDATE_POLL = setInterval(async () => {
    try {
      const st = await api('/api/v1/updates/server/status');
      if (st.state === 'queued' || st.state === 'updating') {
        renderUpdateBox('⏳ ' + esc(st.message || 'آپدیت در حال انجام است...'), 'var(--warn)');
      } else {
        clearInterval(UPDATE_POLL); UPDATE_POLL = null;
        if (st.state === 'succeeded') {
          renderUpdateBox('✅ ' + esc(st.message || 'آپدیت انجام شد.'), 'var(--ok)');
          toast('آپدیت سرور با موفقیت انجام شد');
          setTimeout(() => location.reload(), 1500);
        } else {
          renderUpdateBox('❌ ' + esc(st.message || 'آپدیت ناموفق بود.'), 'var(--err)');
          toast(st.message || 'آپدیت ناموفق بود');
        }
      }
    } catch {
      renderUpdateBox('⏳ سرور در حال راه‌اندازی مجدد با نسخه جدید است...', 'var(--warn)');
    }
  }, 3000);
}
async function checkServerUpdate() {
  const btnApply = document.getElementById('btnApplyUpdate');
  btnApply.classList.add('hidden');
  renderUpdateBox('در حال بررسی نسخه جدید از GitHub...', 'var(--muted)');
  try {
    const d = await api('/api/v1/updates/server/check', {method:'POST'});
    LAST_UPDATE_INFO = d;
    document.getElementById('serverVerLine').innerHTML = 'نسخه فعلی: <code>' + esc(d.current_version) + '</code> • کامیت: <code>' + esc(d.current_commit||'unknown') + '</code> • مخزن: <code>' + esc(d.repo) + '@' + esc(d.branch) + '</code>';
    if (!d.remote_checked && d.check_error) {
      renderUpdateBox('⚠️ بررسی آنلاین ناموفق بود: ' + esc(d.check_error), 'var(--err)');
      toast('بررسی آپدیت ناموفق بود');
      return;
    }
    if (d.update_available) {
      const l = d.latest || {};
      const label = d.source === 'github_release'
        ? ('نسخه جدید منتشر شده: <code>' + esc(l.version || l.tag) + '</code>')
        : d.source === 'github_commit'
          ? ('کامیت جدید موجود است: <code>' + esc(l.commit) + '</code>' + (l.message ? ' — ' + esc(l.message) : ''))
          : ('نسخه جدید ثبت‌شده: <code>' + esc(l.version) + '</code>');
      let html = '🚀 ' + label;
      if (d.updater_enabled) {
        btnApply.classList.remove('hidden');
        html += '<div style="margin-top:6px;color:var(--muted)">برای دریافت، بیلد و راه‌اندازی مجدد خودکار روی دکمه «نصب آپدیت جدید» بزنید.</div>';
      } else {
        html += '<div style="margin-top:6px;color:var(--warn)">آپدیت یک‌کلیکه هنوز روی سرور فعال نیست. یک‌بار روی سرور اجرا کنید: <code>' + esc(d.update_command) + '</code> (پس از آن دکمه نصب خودکار فعال می‌شود).</div>';
      }
      renderUpdateBox(html, 'var(--ok)');
      toast('آپدیت جدید سرور پیدا شد');
    } else {
      renderUpdateBox('✅ سرور روی آخرین نسخه و کامیت موجود است.', 'var(--ok)');
      toast('سرور روی آخرین نسخه است.');
    }
  } catch (e) {
    renderUpdateBox('❌ ' + esc(e.message), 'var(--err)');
    toast(e.message);
  }
}
async function applyServerUpdate() {
  const btnApply = document.getElementById('btnApplyUpdate');
  const l = (LAST_UPDATE_INFO && LAST_UPDATE_INFO.latest) || {};
  btnApply.classList.add('hidden');
  renderUpdateBox('⏳ در حال ارسال درخواست آپدیت...', 'var(--warn)');
  try {
    const d = await api('/api/v1/updates/server/apply', {method:'POST', body:JSON.stringify({
      commit: l.full_commit || l.commit || '', version: l.version || ''
    })});
    renderUpdateBox('⏳ ' + esc(d.message || 'درخواست آپدیت ثبت شد...'), 'var(--warn)');
    toast('آپدیت سرور شروع شد');
    startUpdatePolling();
  } catch (e) {
    renderUpdateBox('❌ ' + esc(e.message), 'var(--err)');
    toast(e.message);
  }
}
async function loadAppDownloads() {
  try {
    const d = await api('/api/v1/downloads/apps');
    const apps = d.apps || [];
    const fmtSize = (b) => b > 0 ? (b / 1048576).toFixed(2) + ' MB' : '';
    const html = apps.map(a => {
      if (a.available) {
        const meta = esc(a.filename) + (a.size_bytes ? ' (' + fmtSize(a.size_bytes) + ')' : '');
        return `<button class="${a.mode==='admin'?'':'sec'}" onclick="downloadClientApp('${esc(a.mode)}','${esc(a.filename)}')">دانلود ${esc(a.label)} — ${meta}</button>`;
      }
      return `<span class="badge">${esc(a.label)}: هنوز روی سرور آپلود نشده</span>`;
    }).join('') || '<span class="badge">فایلی موجود نیست</span>';
    const box = document.getElementById('appDownloadsList');
    if (box) box.innerHTML = html;
    const loginDl = document.getElementById('loginDownloads');
    if (loginDl) {
      const userApp = apps.find(x => x.mode === 'user');
      if (userApp && userApp.available) {
        loginDl.innerHTML = `<button class="sec" style="width:100%" onclick="downloadClientApp('user','${esc(userApp.filename)}')">دانلود ${esc(userApp.label)} (${fmtSize(userApp.size_bytes)})</button>`;
      } else {
        loginDl.innerHTML = '<span style="color:var(--muted)">اپ کاربر ویندوز پس از آپلود مدیر ارشد اینجا در دسترس خواهد بود.</span>';
      }
    }
  } catch {}
}
async function downloadClientApp(mode, filename) {
  try {
    const url = mode === 'admin' ? '/api/v1/downloads/client/admin' : '/api/v1/downloads/client/user';
    const headers = {};
    if (mode === 'admin' && TOKEN) headers['Authorization'] = 'Bearer ' + TOKEN;
    const res = await fetch(url, { headers, cache: 'no-store' });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error((err.error && err.error.message) || ('HTTP ' + res.status));
    }
    const blob = await res.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename || (mode === 'admin' ? 'NR-Admin-Setup.exe' : 'NR-User-Setup.exe');
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  } catch (e) { toast(e.message); }
}
async function uploadReleaseFile() {
  const input = document.getElementById('uFileInput');
  const out = document.getElementById('uUploadOut');
  const btn = document.getElementById('btnUploadRelease');
  if (!input.files || !input.files[0]) { toast('ابتدا فایل نصاب را انتخاب کنید.'); return; }
  const file = input.files[0];
  btn.disabled = true; btn.textContent = 'در حال آپلود...';
  out.textContent = 'در حال ارسال ' + file.name + ' ...';
  try {
    const res = await fetch('/api/v1/updates/upload?filename=' + encodeURIComponent(file.name), {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + TOKEN, 'Content-Type': 'application/octet-stream' },
      body: file
    });
    const d = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error((d.error && d.error.message) || ('HTTP ' + res.status));
    document.getElementById('uFile').value = d.filename;
    document.getElementById('uSha').value = d.sha256;
    out.style.color = 'var(--ok)';
    out.textContent = 'آپلود شد: ' + d.filename + ' (' + (d.size_bytes/1048576).toFixed(2) + ' MB)';
    toast('فایل نصاب آپلود شد و آماده دانلود است');
    loadAppDownloads();
  } catch (e) {
    out.style.color = 'var(--err)';
    out.textContent = e.message;
    toast(e.message);
  } finally { btn.disabled = false; btn.textContent = 'آپلود فایل نصاب به سرور'; }
}
async function fetchGithubClients() {
  const btn = document.getElementById('btnFetchGhClients');
  const out = document.getElementById('uUploadOut');
  btn.disabled = true; btn.textContent = 'در حال دریافت از GitHub...';
  out.style.color = 'var(--warn)'; out.textContent = 'در حال دانلود نصاب‌های جدید از آخرین Release گیتهاب و حذف نسخه‌های قبلی...';
  try {
    const d = await api('/api/v1/updates/fetch-github-clients', { method: 'POST' });
    const names = (d.files || []).map(f => f.filename).join('، ');
    const removed = (d.removed_old || []).length;
    out.style.color = 'var(--ok)';
    out.textContent = 'دریافت شد (' + esc(d.tag) + '): ' + esc(names) + (removed > 0 ? ' — ' + removed + ' فایل قبلی پاک شد.' : '');
    toast('کلاینت‌های جدید از GitHub دریافت شدند');
    loadAppDownloads();
  } catch (e) {
    out.style.color = 'var(--err)'; out.textContent = e.message;
    toast(e.message);
  } finally { btn.disabled = false; btn.textContent = 'دریافت کلاینت‌ها از GitHub (و حذف قبلی‌ها)'; }
}
if (TOKEN) boot(); else loadAppDownloads();
</script>
</body>
</html>
"##;
