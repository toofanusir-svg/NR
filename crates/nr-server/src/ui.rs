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
  .hidden { display:none; }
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
      <div id="loginErr" style="color:var(--err);font-size:13px"></div>
    </div>
  </div>

  <div id="app" class="hidden">
    <div class="card tabs">
      <button class="active" onclick="showTab('overview',this)">داشبورد</button>
      <button onclick="showTab('resellers',this)">ریسلرها</button>
      <button onclick="showTab('admins',this)">مدیران</button>
      <button onclick="showTab('users',this)">کاربران و شناسه‌ها</button>
      <button onclick="showTab('updates',this)">به‌روزرسانی سرور و کلاینت</button>
      <button onclick="showTab('audit',this)">لاگ امنیتی</button>
    </div>

    <div id="tab-overview" class="card">
      <div class="grid" id="statsGrid"></div>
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
        <button onclick="createReseller()">ایجاد ریسلر</button>
      </div>
      <div id="rCodeOut" style="margin-top:8px;color:var(--ok)"></div>
      <table><thead><tr><th>نام</th><th>شناسه</th><th>ایمیل</th><th>مدیران</th><th>زنده</th><th>نشست</th><th>وضعیت</th></tr></thead><tbody id="resellersBody"></tbody></table>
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
        <button onclick="createAdmin()">ایجاد مدیر</button>
      </div>
      <div id="aCodeOut" style="margin-top:8px;color:var(--ok)"></div>
      <table><thead><tr><th>نام</th><th>شناسه</th><th>ریسلر</th><th>ایمیل</th><th>زنده</th><th>نشست</th><th>فایل</th><th>وضعیت</th></tr></thead><tbody id="adminsBody"></tbody></table>
    </div>

    <div id="tab-users" class="card hidden">
      <h3>کاربران و شناسه‌های ۱۲ رقمی</h3>
      <div class="row">
        <input id="uAdminId" list="adminOptions" placeholder="نام یا شناسه مدیر (یا root برای مدیر ارشد)" style="min-width:260px" />
        <datalist id="adminOptions"></datalist>
        <input id="uName" placeholder="نام کاربر" />
        <input id="uEmail" placeholder="ایمیل" />
        <input id="uPass" type="password" placeholder="رمز (حداقل ۱۰ کاراکتر)" />
        <button onclick="createUser()">ایجاد کاربر</button>
      </div>
      <div id="uCodeOut" style="margin-top:8px;color:var(--ok)"></div>
      <table><thead><tr><th>نام</th><th>ایمیل</th><th>شناسه ۱۲ رقمی</th><th>وضعیت اتصال</th><th>مدیر</th><th>فعال</th></tr></thead><tbody id="usersBody"></tbody></table>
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
      <h3>رویدادهای ممیزی و امنیت</h3>
      <table><thead><tr><th>زمان</th><th>نقش</th><th>عملیات</th><th>هدف</th><th>IP</th></tr></thead><tbody id="auditBody"></tbody></table>
    </div>
  </div>
</div>
<div id="toast"></div>
<script>
let TOKEN = localStorage.getItem('nr_token') || '';
let ME_ROLE = '';
let LAST_UPDATE_INFO = null;
let UPDATE_POLL = null;
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const toast = (m) => { const t=document.getElementById('toast'); t.textContent=m; t.style.display='block'; setTimeout(()=>t.style.display='none',3500); };
async function api(path, opts={}) {
  const headers = {'Content-Type':'application/json', ...(opts.headers||{})};
  if (TOKEN) headers['Authorization'] = 'Bearer ' + TOKEN;
  const res = await fetch(path, {...opts, headers});
  if (res.status === 204) return null;
  const data = await res.json().catch(()=>({}));
  if (!res.ok) throw new Error((data.error && data.error.message) || ('HTTP ' + res.status));
  return data;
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
  document.querySelectorAll('[id^="tab-"]').forEach(el=>el.classList.add('hidden'));
  document.getElementById('tab-'+name).classList.remove('hidden');
  document.querySelectorAll('.tabs button').forEach(b=>b.classList.remove('active'));
  btn.classList.add('active');
  refresh();
}
async function boot() {
  try {
    const me = await api('/api/v1/me');
    ME_ROLE = me.role || '';
    document.getElementById('loginBox').classList.add('hidden');
    document.getElementById('app').classList.remove('hidden');
    document.getElementById('userBar').classList.remove('hidden');
    document.getElementById('whoami').textContent = me.full_name + ' (' + me.role + ')';
    document.getElementById('aResId').classList.toggle('hidden', ME_ROLE !== 'root_admin');
    document.getElementById('uAdminId').classList.toggle('hidden', ME_ROLE === 'admin');
    refresh();
  } catch { TOKEN=''; localStorage.removeItem('nr_token'); }
}
async function refresh() {
  try {
    const s = await api('/api/v1/stats/overview');
    document.getElementById('statsGrid').innerHTML = `
      <div class="stat">نسخه سرور<b>${esc(s.server_version)}</b><div style="color:var(--muted);font-size:12px">commit: <code>${esc(s.server_commit||'unknown')}</code></div></div>
      <div class="stat">ریسلرها<b>${s.resellers_count}</b></div>
      <div class="stat">مدیران<b>${s.admins_count}</b></div>
      <div class="stat">کل کاربران<b>${s.users_count}</b></div>
      <div class="stat">کاربران زنده<b>${s.live_users_count}</b></div>
      <div class="stat">نشست فعال<b>${s.active_sessions_count}</b></div>
      <div class="stat">سرورهای Relay<b>${s.relays_count}</b></div>
      <div class="stat">نسخه‌های منتشرشده<b>${s.releases_count}</b></div>`;
    const r = await api('/api/v1/resellers').catch(()=>({items:[]}));
    document.getElementById('resellersBody').innerHTML = r.items.map(x=>`<tr><td>${esc(x.display_name)}</td><td><code title="${esc(x.id)}">${esc((x.id||'').slice(0,8))}</code></td><td>${esc(x.email)}</td><td>${x.used_admins||0}/${x.max_admins}</td><td>${x.allocated_live||0}/${x.max_live_users}</td><td>${x.allocated_sessions||0}/${x.max_concurrent_sessions}</td><td><span class="badge ${x.is_active?'ok':'err'}">${x.is_active?'فعال':'غیرفعال'}</span></td></tr>`).join('');
    document.getElementById('resellerOptions').innerHTML = (ME_ROLE === 'root_admin' ? '<option value="root">مدیر ارشد (root)</option>' : '') + r.items.map(x=>`<option value="${esc(x.display_name)}">${esc(x.email)}</option>`).join('');
    const a = await api('/api/v1/admins').catch(()=>({items:[]}));
    document.getElementById('adminsBody').innerHTML = a.items.map(x=>`<tr><td>${esc(x.display_name)}</td><td><code title="${esc(x.id)}">${esc((x.id||'').slice(0,8))}</code></td><td>${esc(x.reseller_name || (x.reseller_id==='root'?'مدیر ارشد (root)':x.reseller_id))}</td><td>${esc(x.email)}</td><td>${x.max_live_users}</td><td>${x.max_concurrent_sessions}</td><td>${x.allow_file_transfer?'مجاز':'بسته'}</td><td><span class="badge ${x.is_active?'ok':'err'}">${x.is_active?'فعال':'غیرفعال'}</span></td></tr>`).join('');
    document.getElementById('adminOptions').innerHTML = (ME_ROLE === 'root_admin' ? '<option value="root">مدیر ارشد (root)</option>' : '') + a.items.map(x=>`<option value="${esc(x.display_name)}">${esc(x.email)}</option>`).join('');
    const u = await api('/api/v1/users').catch(()=>({items:[]}));
    document.getElementById('usersBody').innerHTML = u.items.map(x=>`<tr><td>${esc(x.full_name||'')}</td><td>${esc(x.email||'')}</td><td><code>${esc(x.public_id)}</code></td><td><span class="badge ${x.presence==='live'?'ok':''}">${esc(x.presence)}</span></td><td>${esc(x.admin_name || (x.admin_id==='root'?'مدیر ارشد (root)':(x.admin_id||'').slice(0,8)))}</td><td>${x.is_active?'بله':'خیر'}</td></tr>`).join('');
    const rel = await api('/api/v1/updates/releases').catch(()=>({items:[]}));
    document.getElementById('releasesBody').innerHTML = rel.items.map(x=>`<tr><td>${x.target}</td><td>${x.platform}</td><td><code>${x.version}</code></td><td><code>${x.download_url}</code></td><td>${x.is_mandatory?'بله':'خیر'}</td></tr>`).join('');
    const au = await api('/api/v1/audit-logs').catch(()=>({items:[]}));
    document.getElementById('auditBody').innerHTML = au.items.slice(0,40).map(x=>`<tr><td>${new Date(x.occurred_at*1000).toLocaleString('fa-IR')}</td><td>${x.actor_role}</td><td><code>${x.action}</code></td><td>${x.target}</td><td>${x.ip}</td></tr>`).join('');
    document.getElementById('serverVerLine').innerHTML = 'نسخه فعلی: <code>' + esc(s.server_version) + '</code> • کامیت: <code>' + esc(s.server_commit||'unknown') + '</code>';
    if (ME_ROLE === 'root_admin' && !UPDATE_POLL) { loadServerUpdateStatus(); }
  } catch (e) { toast(e.message); }
}
async function createReseller() {
  try {
    const d = await api('/api/v1/resellers', {method:'POST', body:JSON.stringify({
      display_name: rName.value, email: rEmail.value, password: rPass.value,
      max_admins: +rMaxA.value, max_live_users: +rMaxL.value, max_concurrent_sessions: +rMaxS.value
    })});
    rCodeOut.innerHTML = 'کد امنیتی ریسلر (فقط همین یک‌بار نمایش داده می‌شود): <code>' + d.security_code_once + '</code>';
    toast('ریسلر ایجاد شد'); refresh();
  } catch (e) { toast(e.message); }
}
async function createAdmin() {
  try {
    const d = await api('/api/v1/admins', {method:'POST', body:JSON.stringify({
      reseller_id: aResId.value, display_name: aName.value, email: aEmail.value, password: aPass.value,
      max_live_users: +aMaxL.value, max_concurrent_sessions: +aMaxS.value
    })});
    aCodeOut.innerHTML = 'کد امنیتی مدیر (فقط همین یک‌بار نمایش داده می‌شود): <code>' + esc(d.security_code_once) + '</code>';
    toast('مدیر ایجاد شد'); refresh();
  } catch (e) { toast(e.message); }
}
async function createUser() {
  try {
    const d = await api('/api/v1/users', {method:'POST', body:JSON.stringify({
      admin_id: uAdminId.value, full_name: uName.value, email: uEmail.value, password: uPass.value
    })});
    uCodeOut.innerHTML = 'شناسه ۱۲ رقمی: <code>' + esc(d.public_id) + '</code> — کد امنیتی کاربر (فقط همین یک‌بار): <code>' + esc(d.security_code_once) + '</code>';
    toast('کاربر ایجاد شد'); refresh();
  } catch (e) { toast(e.message); }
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
if (TOKEN) boot();
</script>
</body>
</html>
"##;
