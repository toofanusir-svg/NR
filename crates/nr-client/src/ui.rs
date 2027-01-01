//! RustDesk-inspired RTL Persian Desktop UI for NR Client (Portable & Installed Service modes).

pub fn build_ui_html(mode: &str, server_url: &str) -> String {
    let role_badge = if mode == "admin" { "NR Admin" } else { "NR User" };
    format!(
        r##"<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<title>{role_badge} — Remote Desktop v{ver}</title>
<style>
  :root {{
    --bg-main: #14151a;
    --bg-side: #202127;
    --bg-bar: #1b1c22;
    --bg-card: #1b1c22;
    --bg-input: #14151a;
    --border: #2c2f3a;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #1a6ef5;
    --accent-hover: #2f7df8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --err: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  html, body {{
    margin: 0; padding: 0; height: 100%;
    font-family: "Segoe UI", Tahoma, system-ui, sans-serif;
    background: var(--bg-main); color: var(--text);
    overflow: hidden;
  }}
  .app {{ display: flex; flex-direction: column; height: 100vh; }}

  /* Compact RustDesk top bar */
  .topbar {{
    height: 44px; min-height: 44px;
    background: var(--bg-bar);
    border-bottom: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between;
    padding: 0 14px;
    user-select: none;
  }}
  .brand {{ display: flex; align-items: center; gap: 9px; font-weight: 700; font-size: 14px; }}
  .brand svg {{ width: 22px; height: 22px; }}
  .pill {{
    font-size: 11px; padding: 3px 9px; border-radius: 999px;
    background: #272a34; color: #cbd5e1; border: 1px solid #353947;
  }}
  .pill.svc {{ background: rgba(34,197,94,.12); color: #86efac; border-color: rgba(34,197,94,.35); }}
  .icon-btn {{
    background: transparent; border: none; color: #cbd5e1; cursor: pointer;
    width: 30px; height: 30px; border-radius: 7px;
    display: inline-flex; align-items: center; justify-content: center;
    padding: 0; transition: background .15s;
  }}
  .icon-btn:hover {{ background: #2a2e3a; color: #fff; }}
  .icon-btn svg {{ width: 17px; height: 17px; }}

  /* Two-column RustDesk layout */
  .shell {{
    flex: 1; display: grid; grid-template-columns: 278px 1fr;
    min-height: 0; overflow: hidden;
  }}

  /* Side panel (Your Desktop) */
  .sidebar {{
    background: var(--bg-side);
    border-left: 1px solid var(--border);
    display: flex; flex-direction: column;
    overflow-y: auto;
  }}
  .side-top {{ padding: 20px 20px 16px; flex: 1; }}
  .side-title {{ font-size: 20px; font-weight: 700; margin: 0 0 6px; letter-spacing: -.2px; }}
  .side-sub {{ font-size: 12px; color: var(--muted); line-height: 1.55; margin: 0 0 22px; }}
  .metric-block {{
    border-right: 3px solid var(--accent);
    padding-right: 12px; margin-bottom: 22px;
  }}
  .metric-head {{
    display: flex; align-items: center; justify-content: space-between;
    font-size: 12px; color: var(--muted); margin-bottom: 6px;
  }}
  .id-value {{
    font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
    font-size: 22px; font-weight: 600; letter-spacing: 1px;
    direction: ltr; text-align: right; color: #ffffff;
    cursor: pointer; transition: color .15s;
  }}
  .id-value:hover {{ color: #60a5fa; }}
  .pw-row {{ display: flex; align-items: center; justify-content: space-between; gap: 6px; }}
  .pw-value {{
    font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
    font-size: 17px; font-weight: 600; direction: ltr; color: #f8fafc;
    cursor: pointer; letter-spacing: 1px;
  }}
  .pw-value:hover {{ color: #60a5fa; }}
  .pw-actions {{ display: flex; align-items: center; gap: 2px; }}

  /* Vibrant RustDesk Pink-Magenta Install Card */
  .install-card {{
    background: linear-gradient(145deg, #c026d3 0%, #ec4899 52%, #fb7185 100%);
    padding: 20px 18px;
    color: #fff;
  }}
  .install-card p {{
    margin: 0 0 16px; font-size: 12.5px; line-height: 1.7;
    color: rgba(255,255,255,.95);
  }}
  .btn-install {{
    width: 100%; height: 42px; border-radius: 9px;
    background: rgba(255,255,255,.08);
    border: 1.5px solid rgba(255,255,255,.85);
    color: #fff; font-size: 15px; font-weight: 700; font-family: inherit;
    cursor: pointer; transition: background .15s, transform .1s;
  }}
  .btn-install:hover {{ background: rgba(255,255,255,.22); }}
  .btn-install:active {{ transform: scale(.99); }}

  .svc-card {{
    margin: 12px; padding: 14px; border-radius: 10px;
    background: rgba(34,197,94,.08);
    border: 1px solid rgba(34,197,94,.3);
  }}
  .svc-card h4 {{ margin: 0 0 6px; font-size: 13px; color: #86efac; display: flex; align-items: center; gap: 6px; }}
  .svc-card p {{ margin: 0 0 10px; font-size: 12px; color: #cbd5e1; line-height: 1.55; }}
  .svc-btns {{ display: flex; gap: 6px; flex-wrap: wrap; }}

  /* Main panel */
  .main {{
    padding: 22px 26px 14px;
    display: flex; flex-direction: column; min-height: 0; overflow: hidden;
  }}
  .connect-card {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px 20px 16px;
    max-width: 680px;
    margin-bottom: 18px;
  }}
  .connect-head {{
    display: flex; align-items: center; gap: 8px;
    font-size: 17px; font-weight: 700; margin-bottom: 12px;
  }}
  .help-dot {{
    width: 18px; height: 18px; border-radius: 50%;
    border: 1px solid #64748b; color: #94a3b8;
    font-size: 11px; display: inline-flex; align-items: center; justify-content: center;
    cursor: help;
  }}
  .peer-input {{
    width: 100%; height: 48px;
    background: var(--bg-input);
    border: 1px solid #3c4252;
    border-radius: 9px;
    padding: 0 16px;
    color: #fff; font-size: 17px; font-family: ui-monospace, Consolas, monospace;
    direction: ltr; text-align: right; outline: none;
    transition: border-color .15s;
  }}
  .peer-input:focus {{ border-color: var(--accent); }}
  .peer-input::placeholder {{ color: #64748b; font-family: "Segoe UI", Tahoma, sans-serif; font-size: 15px; }}
  .connect-actions {{
    display: flex; align-items: center; justify-content: flex-end; gap: 8px;
    margin-top: 12px;
  }}
  .btn-primary {{
    background: var(--accent); color: #fff; border: none;
    height: 36px; padding: 0 22px; border-radius: 7px;
    font-family: inherit; font-size: 14px; font-weight: 700; cursor: pointer;
    transition: background .15s;
  }}
  .btn-primary:hover {{ background: var(--accent-hover); }}
  .btn-chev {{
    background: transparent; color: #cbd5e1;
    border: 1px solid #3b4050; border-radius: 7px;
    width: 36px; height: 36px; cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center;
  }}
  .btn-chev:hover {{ background: #262a36; color: #fff; }}
  .btn-sec {{
    background: #272b36; color: #e2e8f0; border: 1px solid #383d4d;
    border-radius: 7px; padding: 7px 13px; font-family: inherit; font-size: 12.5px; cursor: pointer;
  }}
  .btn-sec:hover {{ background: #323746; }}
  .btn-ok {{
    background: #16a34a; color: #fff; border: none;
    border-radius: 7px; padding: 7px 13px; font-family: inherit; font-size: 12.5px; font-weight: 600; cursor: pointer;
  }}
  .btn-danger {{
    background: #dc2626; color: #fff; border: none;
    border-radius: 7px; padding: 7px 13px; font-family: inherit; font-size: 12.5px; font-weight: 600; cursor: pointer;
  }}

  .opts-drawer {{
    margin-top: 12px; padding-top: 12px;
    border-top: 1px solid var(--border);
    display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px;
  }}
  .field label {{ display: block; font-size: 11px; color: var(--muted); margin-bottom: 4px; }}
  .input, select {{
    width: 100%; padding: 8px 10px; border-radius: 7px;
    background: var(--bg-input); border: 1px solid #363b4a;
    color: var(--text); font-family: inherit; font-size: 13px; outline: none;
  }}
  .input:focus, select:focus {{ border-color: var(--accent); }}

  /* Alert banners (only visible when incoming/sharing) */
  .banner {{
    border-radius: 10px; padding: 11px 14px; margin-bottom: 12px;
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    font-size: 13px;
  }}
  .banner.in {{ background: rgba(34,197,94,.12); border: 1px solid rgba(34,197,94,.4); }}
  .banner.share {{ background: rgba(26,110,245,.14); border: 1px solid rgba(26,110,245,.45); }}

  /* Horizontal Icon Tabs (matching RustDesk) */
  .tabs-bar {{
    display: flex; align-items: center; justify-content: space-between;
    border-bottom: 1px solid var(--border);
    margin-bottom: 14px; min-height: 42px;
  }}
  .tabs-left {{ display: flex; align-items: center; gap: 6px; }}
  .tab-btn {{
    background: transparent; border: none; color: #94a3b8;
    height: 42px; padding: 0 13px; cursor: pointer;
    display: inline-flex; align-items: center; gap: 6px;
    border-bottom: 2px solid transparent; font-family: inherit; font-size: 12.5px;
    transition: color .15s, border-color .15s;
  }}
  .tab-btn:hover {{ color: #e2e8f0; }}
  .tab-btn.active {{ color: #ffffff; border-bottom-color: #ffffff; font-weight: 600; }}
  .tab-btn svg {{ width: 18px; height: 18px; }}
  .tabs-right {{ display: flex; align-items: center; gap: 6px; }}
  .search-input {{
    width: 170px; height: 30px; border-radius: 6px;
    background: var(--bg-card); border: 1px solid #353947;
    color: var(--text); padding: 0 9px; font-size: 12px; font-family: inherit;
  }}

  .tab-body {{ flex: 1; overflow-y: auto; padding-bottom: 12px; min-height: 0; }}
  .empty {{
    height: 100%; min-height: 170px;
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    color: #94a3b8; text-align: center; gap: 10px; font-size: 13.5px;
  }}
  .empty svg {{ width: 44px; height: 44px; opacity: .7; }}

  /* Session cards grid/list */
  .cards-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(215px, 1fr)); gap: 12px; }}
  .cards-list {{ display: flex; flex-direction: column; gap: 8px; }}
  .sess-card {{
    background: var(--bg-card); border: 1px solid var(--border);
    border-radius: 10px; padding: 13px 14px;
    display: flex; flex-direction: column; gap: 8px;
    transition: border-color .15s;
  }}
  .sess-card:hover {{ border-color: #4b5563; }}
  .sess-id {{
    font-family: ui-monospace, Consolas, monospace; font-size: 15px; font-weight: 700;
    direction: ltr; text-align: right; color: #f8fafc;
  }}
  .sess-meta {{ font-size: 11.5px; color: var(--muted); display: flex; justify-content: space-between; align-items: center; }}
  .sess-actions {{ display: flex; gap: 6px; align-items: center; }}

  .panel-card {{
    background: var(--bg-card); border: 1px solid var(--border);
    border-radius: 12px; padding: 16px 18px; margin-bottom: 12px;
    max-width: 760px;
  }}
  .panel-card h3 {{ margin: 0 0 12px; font-size: 15px; }}
  .row {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ text-align: right; padding: 8px 6px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; }}
  code {{ font-family: ui-monospace, Consolas, monospace; direction: ltr; display: inline-block; background: #101116; padding: 2px 6px; border-radius: 5px; font-size: 12px; }}

  /* Bottom Status Bar */
  .statusbar {{
    height: 36px; min-height: 36px;
    background: var(--bg-bar);
    border-top: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between;
    padding: 0 16px; font-size: 12px; color: #cbd5e1;
  }}
  .status-left {{ display: flex; align-items: center; gap: 8px; }}
  .dot {{ width: 9px; height: 9px; border-radius: 50%; background: var(--warn); }}
  .dot.live {{ background: var(--ok); box-shadow: 0 0 8px rgba(34,197,94,.6); }}
  .dot.offline {{ background: var(--err); }}
  .status-link {{ color: #e2e8f0; text-decoration: underline; cursor: pointer; }}
  .status-link:hover {{ color: #60a5fa; }}

  .ok {{ color: #86efac; }} .err {{ color: #fca5a5; }} .warn {{ color: #fcd34d; }} .muted {{ color: var(--muted); font-size: 12px; }}
  .hidden {{ display: none !important; }}

  /* Viewer Modal & Sub-modals */
  #viewerModal {{ position: fixed; inset: 0; background: #07080c; z-index: 999; display: flex; flex-direction: column; }}
  #viewerBar {{ background: var(--bg-bar); border-bottom: 1px solid var(--border); padding: 9px 14px; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }}
  #viewerStage {{ flex: 1; overflow: auto; display: flex; align-items: center; justify-content: center; padding: 8px; outline: none; }}
  #remoteScreen {{ max-width: 100%; max-height: 100%; background: #000; border: 1px solid var(--border); user-select: none; cursor: crosshair; }}
  .modal-bg {{
    position: fixed; inset: 0; background: rgba(0,0,0,.65);
    z-index: 1000; display: flex; align-items: center; justify-content: center; padding: 16px;
  }}
  .modal-box {{
    background: var(--bg-side); border: 1px solid var(--border);
    border-radius: 12px; padding: 18px 20px; width: 100%; max-width: 390px;
  }}
  .modal-box h3 {{ margin: 0 0 10px; font-size: 16px; }}
  #toast {{
    position: fixed; bottom: 48px; left: 50%; transform: translateX(-50%);
    background: #1f2937; color: #f8fafc; border: 1px solid #374151;
    padding: 8px 16px; border-radius: 8px; font-size: 12.5px; z-index: 1200;
    box-shadow: 0 10px 25px rgba(0,0,0,.45);
  }}
  @media (max-width: 780px) {{
    .shell {{ grid-template-columns: 1fr; overflow-y: auto; }}
    .sidebar {{ border-left: none; border-bottom: 1px solid var(--border); }}
    html, body {{ overflow: auto; }}
    .app {{ height: auto; min-height: 100vh; }}
  }}
</style>
</head>
<body>
<div class="app">
  <!-- Compact Top Bar -->
  <header class="topbar">
    <div class="brand">
      <svg viewBox="0 0 24 24" fill="none">
        <circle cx="12" cy="12" r="10" stroke="#1a6ef5" stroke-width="2.4"/>
        <path d="M8.5 14.5L11 12L8.5 9.5M12.5 14.5H15.5" stroke="#60a5fa" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <span>NR Remote Desktop</span>
      <span id="modePill" class="pill">حالت پرتابل</span>
    </div>
    <div class="row">
      <button class="icon-btn" title="بررسی آپدیت" onclick="checkUpdate()">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>
      </button>
      <button class="icon-btn" title="تنظیمات و سرور" onclick="switchTab('settings')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
      </button>
    </div>
  </header>

  <div class="shell">
    <!-- Sidebar (RustDesk "Your Desktop") -->
    <aside class="sidebar">
      <div class="side-top">
        <h2 class="side-title">دسکتاپ شما</h2>
        <p class="side-sub">با استفاده از شناسه و رمز زیر می‌توانید به این سیستم متصل شوید.</p>

        <div class="metric-block">
          <div class="metric-head">
            <span>شناسه</span>
            <div class="pw-actions">
              <button class="icon-btn" title="کپی شناسه" onclick="copyText(MY_ID_RAW, 'شناسه کپی شد')">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
              </button>
              <button class="icon-btn" title="دریافت مجدد از سرور" onclick="refreshId()">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="5" r="1.4"/><circle cx="12" cy="12" r="1.4"/><circle cx="12" cy="19" r="1.4"/></svg>
              </button>
            </div>
          </div>
          <div class="id-value" id="myId" onclick="copyText(MY_ID_RAW, 'شناسه کپی شد')">--- --- --- ---</div>
        </div>

        <div class="metric-block">
          <div class="metric-head">
            <span>رمز یک‌بارمصرف (متغیر)</span>
            <div class="pw-actions">
              <button class="icon-btn" title="تولید رمز متغیر جدید" onclick="rotatePassword()">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>
              </button>
              <button class="icon-btn" title="کپی رمز متغیر" onclick="copyText(MY_OTP_PW, 'رمز یک‌بارمصرف کپی شد')">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
              </button>
            </div>
          </div>
          <div class="pw-row">
            <div class="pw-value" id="myOtpPw" onclick="copyText(MY_OTP_PW, 'رمز یک‌بارمصرف کپی شد')">------</div>
          </div>
        </div>

        <div class="metric-block" style="border-right-color:#22c55e">
          <div class="metric-head">
            <span>رمز ثابت (قبل از ورود ویندوز)</span>
            <div class="pw-actions">
              <button class="icon-btn" title="نمایش/مخفی کردن رمز ثابت" onclick="togglePermPw()">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>
              </button>
              <button class="icon-btn" title="تنظیم/ویرایش رمز ثابت" onclick="openPwModal()">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
              </button>
            </div>
          </div>
          <div class="pw-row">
            <div class="pw-value" id="myPermPw" style="font-size:14px;color:#86efac" onclick="copyPermPw()">تنظیم نشده</div>
          </div>
        </div>

        <div id="idErr" class="err" style="font-size:12px;line-height:1.5"></div>
      </div>

      <!-- Pink-Magenta Install Card (visible in Portable mode) -->
      <div id="installCard" class="install-card">
        <p>به‌دلیل محدودیت‌های UAC ویندوز، در حالت پرتابل ممکن است کنترل برخی پنجره‌های مدیریتی ممکن نباشد. برای رفع محدودیت و اجرا به‌صورت سرویس دائمی، روی دکمه زیر کلیک کنید.</p>
        <button class="btn-install" id="btnInstall" onclick="installAsService()">نصب</button>
      </div>

      <!-- Emerald Service Card (visible when installed as Windows Service) -->
      <div id="serviceCard" class="svc-card hidden">
        <h4>● <span id="svcStateText">سرویس نصب‌شده است</span></h4>
        <p id="svcPathText">سرویس پس‌زمینه NRRemoteService روی این سیستم ثبت شده است.</p>
        <div class="svc-btns">
          <button class="btn-sec" onclick="serviceAction('restart')">راه‌اندازی مجدد</button>
          <button class="btn-sec" onclick="uninstallService()">حذف سرویس</button>
        </div>
      </div>
    </aside>

    <!-- Main Area -->
    <main class="main">
      <!-- Incoming / Sharing banners -->
      <div id="incomingBox" class="banner in hidden">
        <div><strong class="ok">درخواست اتصال ریموت دریافت شد!</strong> <span id="incomingText" class="muted"></span></div>
        <div class="row">
          <button class="btn-ok" onclick="respondIncoming(true)">قبول و اشتراک صفحه</button>
          <button class="btn-danger" onclick="respondIncoming(false)">رد</button>
        </div>
      </div>
      <div id="sharingBox" class="banner share hidden">
        <div><strong style="color:#60a5fa">صفحه شما در حال اشتراک است</strong> <span id="sharingText" class="muted"></span></div>
        <button class="btn-danger" onclick="stopSharing()">قطع اشتراک</button>
      </div>

      <!-- Control Remote Desktop Card -->
      <section class="connect-card">
        <div class="connect-head">
          <span>کنترل دسکتاپ ریموت</span>
          <span class="help-dot" title="شناسه ۱۲ رقمی سیستم مقصد را وارد کنید. از منوی کنار دکمه اتصال می‌توانید پروتکل، کیفیت و رمز مقصد را انتخاب کنید.">؟</span>
        </div>
        <input id="peerId" class="peer-input" placeholder="شناسه ۱۲ رقمی مقصد را وارد کنید" maxlength="15" onkeydown="if(event.key==='Enter')connectPeer()" />
        <div class="connect-actions" style="justify-content:space-between;flex-wrap:wrap">
          <input id="peerPassword" class="input" type="password" placeholder="رمز عبور مقصد (اختیاری — برای ورود خودکار)" style="direction:ltr;flex:1;min-width:210px;height:36px" onkeydown="if(event.key==='Enter')connectPeer()" />
          <div class="row">
            <button class="btn-primary" onclick="connectPeer()">اتصال</button>
            <button class="btn-chev" title="گزینه‌های اتصال" onclick="document.getElementById('optsDrawer').classList.toggle('hidden')">
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="6 9 12 15 18 9"/></svg>
            </button>
          </div>
        </div>
        <div id="optsDrawer" class="opts-drawer hidden">
          <div class="field">
            <label>پروتکل انتقال</label>
            <select id="protocol">
              <option value="video_stream">استریم ویدیویی (P2P / MJPEG)</option>
              <option value="vnc_frame">فریمی (VNC Snapshot)</option>
              <option value="rdp">RDP (تونل NAT/P2P)</option>
            </select>
          </div>
          <div class="field">
            <label>اولویت کیفیت</label>
            <select id="quality">
              <option value="balanced">متعادل (Balanced)</option>
              <option value="speed_priority">اولویت سرعت (۱ مگابیت)</option>
              <option value="quality_priority">اولویت کیفیت</option>
            </select>
          </div>
          <div class="field">
            <label>زوم پیش‌فرض</label>
            <select id="zoom" onchange="applyZoom()">
              <option>Fit</option><option>25%</option><option>50%</option><option>75%</option>
              <option>100%</option><option>125%</option><option>150%</option><option>200%</option>
            </select>
          </div>
        </div>
        <div id="connOut" class="muted" style="margin-top:8px"></div>
      </section>

      <!-- RustDesk Icon Tab Bar -->
      <nav class="tabs-bar">
        <div class="tabs-left">
          <button class="tab-btn active" data-tab="recent" onclick="switchTab('recent')" title="نشست‌های اخیر">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/></svg>
            <span>اخیر</span>
          </button>
          <button class="tab-btn" data-tab="fav" onclick="switchTab('fav')" title="علاقه‌مندی‌ها">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>
            <span>نشان‌شده</span>
          </button>
          <button class="tab-btn" data-tab="users" onclick="switchTab('users')" title="کاربران من">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="15" height="11" rx="2"/><rect x="13" y="10" width="9" height="11" rx="1.5"/><line x1="6" y1="18" x2="10" y2="18"/></svg>
            <span>کاربران من</span>
          </button>
          <button class="tab-btn" data-tab="account" onclick="switchTab('account')" title="حساب کاربری">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/><circle cx="12" cy="10" r="2.5"/></svg>
            <span>حساب</span>
          </button>
          <button class="tab-btn" data-tab="settings" onclick="switchTab('settings')" title="تنظیمات و سرور">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.01a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
            <span>تنظیمات</span>
          </button>
        </div>
        <div class="tabs-right">
          <input id="searchBox" class="search-input hidden" placeholder="جستجو..." oninput="renderActiveList()" />
          <button class="icon-btn" title="جستجو" onclick="toggleSearch()">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
          </button>
          <button class="icon-btn" title="تغییر نمایش شبکه‌ای / لیستی" onclick="toggleLayout()">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>
          </button>
        </div>
      </nav>

      <!-- Tab Content -->
      <div class="tab-body">
        <div id="tab-recent"></div>
        <div id="tab-fav" class="hidden"></div>

        <div id="tab-users" class="hidden">
          <div class="row" style="justify-content:space-between;margin-bottom:10px">
            <span id="adminUsersBadge" class="warn">آنلاین: 0 / کل: 0</span>
            <div class="row">
              <button class="btn-sec" onclick="setAdminFilter('all')">همه</button>
              <button class="btn-sec" onclick="setAdminFilter('live')">فقط آنلاین</button>
              <button class="btn-sec" onclick="loadUsers()">تازه‌سازی</button>
            </div>
          </div>
          <div id="adminUsers" class="muted">برای مشاهده لیست کاربران، از تب «حساب» با حساب مدیر وارد شوید.</div>
        </div>

        <div id="tab-account" class="hidden">
          <div class="panel-card">
            <h3>ورود یا ثبت‌نام اختیاری (مبنا: ایمیل یکتا)</h3>
            <div class="row" style="margin-bottom:8px">
              <input id="email" class="input" style="max-width:260px;direction:ltr" type="email" placeholder="ایمیل" />
              <input id="pass" class="input" style="max-width:240px" type="password" placeholder="رمز عبور (حداقل ۱۰ کاراکتر برای ثبت‌نام)" />
              <button class="btn-primary" onclick="login()">ورود</button>
              <button id="btnLogout" class="btn-sec hidden" onclick="logoutClient()">خروج</button>
            </div>
            <div class="row" style="margin-bottom:8px">
              <input id="regName" class="input" style="max-width:260px" placeholder="نام کامل (برای ثبت‌نام)" />
              <input id="regAdminCode" class="input" style="max-width:240px" placeholder="کد امنیتی مدیر (اختیاری)" />
              <button class="btn-sec" onclick="registerAcc()">ثبت‌نام بدون نیاز به ادمین</button>
            </div>
            <div class="row" style="padding-top:10px;border-top:1px solid var(--border)">
              <input id="verifyCode" class="input" style="max-width:200px;direction:ltr" placeholder="کد تأیید ۶ رقمی ایمیل" maxlength="6" />
              <button class="btn-sec" onclick="verifyEmailClient()">تأیید ایمیل</button>
            </div>
            <div id="authOut" class="muted" style="margin-top:10px"></div>
          </div>
        </div>

        <div id="tab-settings" class="hidden">
          <div class="panel-card">
            <h3>تنظیمات سرور اختصاصی</h3>
            <div class="row" style="margin-bottom:10px">
              <select id="cfgScheme" style="width:92px;direction:ltr">
                <option value="https">https</option>
                <option value="http">http</option>
              </select>
              <input id="cfgHost" class="input" style="max-width:220px;direction:ltr" placeholder="192.168.0.1" />
              <input id="cfgPort" class="input" style="max-width:96px;direction:ltr" placeholder="4444" value="4444" />
              <button class="btn-primary" onclick="saveConfig()">ذخیره و اتصال</button>
            </div>
            <label class="muted" style="display:flex;gap:8px;align-items:center;cursor:pointer">
              <input id="cfgInsecure" type="checkbox" /> اجازه گواهی TLS خودامضا / IP محلی (برای تست یا سرور LAN)
            </label>
            <div id="cfgOut" class="muted" style="margin-top:8px"></div>
          </div>
          <div class="panel-card">
            <h3>وضعیت پرتابل / سرویس ویندوز</h3>
            <p class="muted" id="settingsSvcInfo" style="margin-top:0">در حال بررسی وضعیت سرویس...</p>
            <div class="row">
              <button class="btn-primary" id="btnSettingsInstall" onclick="installAsService()">نصب و اجرا به‌عنوان سرویس</button>
              <button class="btn-sec" onclick="serviceAction('start')">شروع</button>
              <button class="btn-sec" onclick="serviceAction('restart')">راه‌اندازی مجدد</button>
              <button class="btn-sec" onclick="serviceAction('stop')">توقف</button>
              <button class="btn-danger" onclick="uninstallService()">حذف سرویس</button>
              <button class="btn-sec" onclick="checkUpdate()">بررسی آپدیت</button>
            </div>
          </div>
        </div>
      </div>
    </main>
  </div>

  <!-- Bottom Status Bar (RustDesk style) -->
  <footer class="statusbar">
    <div class="status-left">
      <span id="statusDot" class="dot"></span>
      <span id="liveText">در حال اتصال به سرور...</span>
      <span class="status-link" onclick="switchTab('settings')">تنظیم سرور اختصاصی</span>
    </div>
    <div class="muted" id="footerMeta" style="direction:ltr">v{ver} • {server_url}</div>
  </footer>
</div>

<!-- Permanent Password Modal -->
<div id="pwModal" class="modal-bg hidden">
  <div class="modal-box">
    <h3>تنظیم رمز ثابت (دائمی)</h3>
    <p class="muted" style="margin-top:0">این رمز علاوه بر رمز یک‌بارمصرف فعال است و پس از نصب سرویس، حتی پس از روشن شدن ویندوز و قبل از لاگین نیز می‌توانید با آن متصل شوید.</p>
    <input id="customPwInput" class="input" type="text" placeholder="رمز ثابت (حداقل ۴ کاراکتر)" style="direction:ltr;margin-bottom:12px" onkeydown="if(event.key==='Enter')saveCustomPw()" />
    <div class="row" style="justify-content:flex-end">
      <button class="btn-sec" onclick="clearCustomPw()">حذف رمز ثابت</button>
      <button class="btn-sec" onclick="document.getElementById('pwModal').classList.add('hidden')">بستن</button>
      <button class="btn-primary" onclick="saveCustomPw()">ذخیره رمز ثابت</button>
    </div>
  </div>
</div>

<!-- Connect Password Prompt Modal -->
<div id="connectPwModal" class="modal-bg hidden">
  <div class="modal-box">
    <h3>رمز عبور دستگاه مقصد</h3>
    <p id="connectPwMsg" class="muted" style="margin-top:0">برای اتصال مستقیم بدون تأیید دستی، رمز یک‌بارمصرف یا ثابت سیستم مقصد را وارد کنید:</p>
    <input id="modalPeerPw" class="input" type="password" placeholder="رمز عبور مقصد" style="direction:ltr;margin-bottom:12px" onkeydown="if(event.key==='Enter')submitConnectPw()" />
    <div class="row" style="justify-content:flex-end">
      <button class="btn-sec" onclick="closeConnectPw(true)">درخواست تأیید دستی</button>
      <button class="btn-sec" onclick="document.getElementById('connectPwModal').classList.add('hidden')">لغو</button>
      <button class="btn-primary" onclick="submitConnectPw()">اتصال با رمز</button>
    </div>
  </div>
</div>

<!-- Remote Viewer Modal -->
<div id="viewerModal" class="hidden">
  <div id="viewerBar">
    <div class="row">
      <strong id="viewerTitle">نشست ریموت</strong>
      <span id="viewerStatus" class="warn">در انتظار تأیید دستگاه مقصد...</span>
      <span id="viewerP2pBadge" class="pill">در حال مذاکره P2P...</span>
      <span id="viewerStats" class="muted" style="direction:ltr;font-size:12px"></span>
    </div>
    <div class="row">
      <select id="viewerProtocol" style="width:auto" onchange="changeViewerProtocol(this.value)">
        <option value="video_stream">استریم ویدیویی</option>
        <option value="vnc_frame">فریمی (VNC)</option>
        <option value="rdp">RDP (تونل NAT/P2P)</option>
      </select>
      <select id="viewerQuality" style="width:auto" onchange="changeViewerQuality(this.value)">
        <option value="speed_priority">اولویت سرعت (۱ مگابیت)</option>
        <option value="balanced">متعادل (Balanced)</option>
        <option value="quality_priority">اولویت کیفیت</option>
      </select>
      <select id="viewerZoom" style="width:auto" onchange="document.getElementById('zoom').value=this.value;applyZoom()">
        <option>Fit</option><option>25%</option><option>50%</option><option>75%</option>
        <option>100%</option><option>125%</option><option>150%</option><option>200%</option>
      </select>
      <button class="btn-danger" onclick="closeViewer()">قطع نشست</button>
    </div>
  </div>
  <div id="viewerStage" tabindex="0">
    <img id="remoteScreen" class="hidden" draggable="false" alt="Remote Screen" />
    <div id="rdpPanel" class="panel-card hidden" style="max-width:520px;text-align:center">
      <h3 style="margin-top:0">اتصال از طریق پروتکل RDP (تونل رمزنگاری‌شده NAT/P2P)</h3>
      <p class="muted">نیازی به IP ولید اختصاصی یا Port Forwarding نیست! این برنامه یک تونل رمزنگاری‌شده (ChaCha20-Poly1305) روی پورت لوکال می‌سازد و <code>mstsc.exe</code> را مستقیم به Remote Desktop مقصد (پورت 3389 لوکال طرف مقابل) وصل می‌کند.</p>
      <div class="row" style="justify-content:center;margin:12px 0">
        <label class="muted">پورت لوکال پروکسی:</label>
        <input id="rdpTunnelPort" class="input" value="3390" style="direction:ltr;width:90px" />
        <button class="btn-ok" onclick="startRdpTunnel()">شروع تونل RDP و اجرای mstsc.exe</button>
      </div>
      <div id="rdpOut" class="muted" style="margin-top:10px;font-size:13px"></div>
      <details style="margin-top:14px;text-align:right">
        <summary class="muted" style="cursor:pointer">اتصال مستقیم دستی با IP (پیشرفته)</summary>
        <div class="row" style="justify-content:center;margin-top:8px">
          <input id="rdpHost" class="input" placeholder="IP مستقیم مقصد" style="direction:ltr;max-width:190px" />
          <input id="rdpPort" class="input" value="3389" style="direction:ltr;width:80px" />
          <button class="btn-sec" onclick="launchRdp()">اجرای مستقیم</button>
        </div>
      </details>
      <div class="row" style="justify-content:center;margin-top:12px">
        <button class="btn-sec" onclick="changeViewerProtocol('video_stream')">بازگشت به استریم ویدیویی</button>
      </div>
    </div>
    <div id="viewerWait" class="muted" style="font-size:17px">در انتظار تأیید طرف مقابل برای اشتراک صفحه...</div>
  </div>
</div>

<div id="toast" class="hidden"></div>

<script>
let TOKEN = '';
let CFG_INITIALIZED = false;
let MY_ID_RAW = '';
let MY_OTP_PW = '';
let MY_PERM_PW = '';
let SHOW_PERM_PW = false;
let RECENT = [];
let FAVORITES = [];
let CURRENT_TAB = 'recent';
let GRID_LAYOUT = true;
let CURRENT_PENDING = null;
let VIEW_SESSION = null;
let VIEW_TIMER = null;
let STATUS_TIMER = null;
let P2P_TIMER = null;
let P2P_DIRECT = false;
let P2P_FRAME_SEQ = 0;
let STREAM_ACTIVE = false;
let FRAME_SEQ = 0;
let LAST_MOVE = 0;
let INPUT_BUF = [];
let LAST_OBJ_URL = null;
let ADMIN_USERS_CACHE = [];
let ADMIN_FILTER = 'all';
let ADMIN_TIMER = null;

const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
function fmtId(id) {{
  const d = String(id || '').replace(/\D/g, '');
  return d ? d.replace(/(\d{{3}})(?=\d)/g, '$1 ') : '--- --- --- ---';
}}
function toast(msg) {{
  const t = document.getElementById('toast');
  t.textContent = msg; t.classList.remove('hidden');
  clearTimeout(window.__toastT);
  window.__toastT = setTimeout(() => t.classList.add('hidden'), 2100);
}}
function copyText(val, msg) {{
  if (!val) return;
  navigator.clipboard?.writeText(val).then(() => toast(msg)).catch(() => toast(val));
}}
function switchTab(name) {{
  CURRENT_TAB = name;
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  ['recent','fav','users','account','settings'].forEach(t => {{
    document.getElementById('tab-' + t).classList.toggle('hidden', t !== name);
  }});
  if (name === 'users' && TOKEN) loadUsers();
  renderActiveList();
}}
function toggleSearch() {{
  const s = document.getElementById('searchBox');
  s.classList.toggle('hidden');
  if (!s.classList.contains('hidden')) s.focus();
  else {{ s.value = ''; renderActiveList(); }}
}}
function toggleLayout() {{ GRID_LAYOUT = !GRID_LAYOUT; renderActiveList(); }}
function isFav(pid) {{ return FAVORITES.some(f => f.public_id === pid); }}

function renderEmpty(title, sub) {{
  return '<div class="empty">' +
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="12" cy="12" r="9"/><circle cx="9" cy="10" r=".9" fill="currentColor"/><circle cx="15" cy="10" r=".9" fill="currentColor"/><path d="M8.5 16c1-1.3 2.2-2 3.5-2s2.5.7 3.5 2" stroke-linecap="round"/></svg>' +
    '<div><div style="color:#e2e8f0;font-weight:600">' + esc(title) + '</div><div class="muted">' + esc(sub) + '</div></div></div>';
}}
function renderSessionList(boxId, items, emptyTitle, emptySub, isFavTab) {{
  const box = document.getElementById(boxId);
  const q = (document.getElementById('searchBox').value || '').trim().toLowerCase();
  const list = items.filter(it => !q || String(it.public_id||'').includes(q) || String(it.label||'').toLowerCase().includes(q));
  if (list.length === 0) {{ box.innerHTML = renderEmpty(emptyTitle, emptySub); return; }}
  const cls = GRID_LAYOUT ? 'cards-grid' : 'cards-list';
  box.innerHTML = '<div class="' + cls + '">' + list.map(it => {{
    const pid = it.public_id || '';
    const fav = isFav(pid);
    return '<div class="sess-card">' +
      '<div class="sess-meta"><span>' + esc(it.label || 'دستگاه ریموت') + '</span><span>' + esc(it.protocol || '') + '</span></div>' +
      '<div class="sess-id">' + esc(fmtId(pid)) + '</div>' +
      '<div class="sess-actions">' +
        '<button class="btn-primary" style="height:30px;padding:0 12px;font-size:12px" onclick="connectUserDirect(\'' + esc(pid) + '\')">اتصال</button>' +
        '<button class="btn-sec" style="padding:5px 9px" title="علاقه‌مندی" onclick="toggleFav(\'' + esc(pid) + '\',\'' + esc(it.label||'') + '\')">' + (fav ? '★' : '☆') + '</button>' +
        (isFavTab ? '' : '<button class="btn-sec" style="padding:5px 9px" title="حذف" onclick="deleteRecent(\'' + esc(pid) + '\')">✕</button>') +
      '</div></div>';
  }}).join('') + '</div>';
}}
function renderActiveList() {{
  if (CURRENT_TAB === 'recent') renderSessionList('tab-recent', RECENT, 'هنوز نشست اخیری ثبت نشده است!', 'یک اتصال جدید را از کادر بالا شروع کنید.', false);
  else if (CURRENT_TAB === 'fav') renderSessionList('tab-fav', FAVORITES, 'مورد نشان‌شده‌ای وجود ندارد', 'با کلیک روی ستاره (☆) دستگاه‌های پرکاربرد را پین کنید.', true);
  else if (CURRENT_TAB === 'users') renderAdminUsers();
}}

function renderStatus(s, forceConfig) {{
  if (!CFG_INITIALIZED || forceConfig) {{
    const raw = (s.server_url || 'https://192.168.0.1:4444').trim();
    try {{
      const u = new URL(raw.includes('://') ? raw : ('https://' + raw));
      document.getElementById('cfgScheme').value = (u.protocol === 'http:') ? 'http' : 'https';
      document.getElementById('cfgHost').value = u.hostname || '192.168.0.1';
      document.getElementById('cfgPort').value = u.port || '4444';
    }} catch {{
      document.getElementById('cfgScheme').value = 'https';
      document.getElementById('cfgHost').value = '192.168.0.1';
      document.getElementById('cfgPort').value = '4444';
    }}
    document.getElementById('cfgInsecure').checked = !!s.allow_insecure_tls;
    CFG_INITIALIZED = true;
  }}
  MY_ID_RAW = s.public_id || '';
  MY_OTP_PW = s.one_time_password || s.access_password || '';
  MY_PERM_PW = s.permanent_password || '';
  if (MY_ID_RAW) document.getElementById('myId').textContent = fmtId(MY_ID_RAW);
  if (MY_OTP_PW) document.getElementById('myOtpPw').textContent = MY_OTP_PW;
  renderPermPw();

  // Restore persisted login state in UI across Windows logoff / restart until explicit Logout
  if (s.logged_in && s.auth_token) {{
    const wasEmpty = !TOKEN;
    TOKEN = s.auth_token;
    document.getElementById('btnLogout').classList.remove('hidden');
    if (s.auth_email) {{
      const ao = document.getElementById('authOut');
      if (ao && (wasEmpty || !ao.textContent)) {{
        ao.className = 'ok';
        ao.textContent = 'وارد شده: ' + s.auth_email + (s.auth_role ? (' (' + s.auth_role + ')') : '');
      }}
    }}
    if (wasEmpty && ['admin','reseller','root_admin'].includes(s.auth_role || '')) {{
      loadUsers();
      if (ADMIN_TIMER) clearInterval(ADMIN_TIMER);
      ADMIN_TIMER = setInterval(loadUsers, 4000);
    }}
  }} else if (!s.logged_in && TOKEN) {{
    TOKEN = '';
    document.getElementById('btnLogout').classList.add('hidden');
    if (ADMIN_TIMER) {{ clearInterval(ADMIN_TIMER); ADMIN_TIMER = null; }}
  }}

  RECENT = s.recent_sessions || [];
  FAVORITES = s.favorites || [];
  renderActiveList();

  const dot = document.getElementById('statusDot');
  const txt = document.getElementById('liveText');
  if (s.presence === 'live') {{ dot.className = 'dot live'; txt.textContent = 'آماده به کار،'; }}
  else if (s.presence === 'connecting') {{ dot.className = 'dot'; txt.textContent = 'در حال اتصال،'; }}
  else {{ dot.className = 'dot offline'; txt.textContent = 'آفلاین،'; }}
  document.getElementById('idErr').textContent = s.last_error || '';

  const svc = s.service || {{}};
  const installed = !!svc.installed;
  const pill = document.getElementById('modePill');
  pill.className = installed ? 'pill svc' : 'pill';
  pill.textContent = installed ? (svc.running ? 'سرویس فعال' : 'سرویس نصب‌شده') : 'حالت پرتابل';
  document.getElementById('footerMeta').textContent = 'v' + (s.version||'') + ' • ' + (installed ? 'Service' : 'Portable') + ' • ' + (s.server_url||'');
  document.getElementById('installCard').classList.toggle('hidden', installed);
  document.getElementById('serviceCard').classList.toggle('hidden', !installed);
  document.getElementById('svcStateText').textContent = svc.running ? 'سرویس فعال است (Running)' : 'سرویس متوقف است';
  document.getElementById('svcPathText').textContent = installed ? ('مسیر سرویس: ' + (svc.bin_path || 'C:\\Program Files\\NR')) : '';
  document.getElementById('settingsSvcInfo').textContent = installed
    ? ('NRRemoteService نصب است (' + (svc.state || '') + '). مسیر: ' + (svc.bin_path || ''))
    : 'برنامه در حال حاضر در حالت پرتابل (بدون نصب سرویس) اجرا شده است.';
  document.getElementById('btnSettingsInstall').classList.toggle('hidden', installed);

  const pending = s.pending_sessions || [];
  if (pending.length > 0 && !s.sharing) {{
    CURRENT_PENDING = pending[0];
    document.getElementById('incomingText').textContent = 'از طرف: ' + (CURRENT_PENDING.from_label || 'ناشناس') + ' • Session: ' + (CURRENT_PENDING.session_id||'').slice(0,10);
    document.getElementById('incomingBox').classList.remove('hidden');
  }} else {{
    CURRENT_PENDING = null;
    document.getElementById('incomingBox').classList.add('hidden');
  }}

  if (s.sharing) {{
    document.getElementById('sharingBox').classList.remove('hidden');
    document.getElementById('sharingText').textContent = s.share_status || 'در حال اشتراک زنده';
  }} else {{
    document.getElementById('sharingBox').classList.add('hidden');
  }}
}}

async function loadStatus() {{
  try {{
    const r = await fetch('/local/status', {{cache:'no-store'}});
    renderStatus(await r.json(), false);
  }} catch {{}}
}}
async function refreshId() {{
  try {{
    const r = await fetch('/local/claim-id', {{method:'POST'}});
    const d = await r.json();
    if (!r.ok) {{ toast((d.error && d.error.message) || 'خطا در دریافت شناسه'); return; }}
    renderStatus(d, false);
    toast('شناسه به‌روزرسانی شد');
  }} catch (e) {{ toast(e.message); }}
}}
function renderPermPw() {{
  const el = document.getElementById('myPermPw');
  if (!el) return;
  if (!MY_PERM_PW) {{ el.textContent = 'تنظیم نشده (کلیک کنید)'; el.style.color = '#94a3b8'; return; }}
  el.style.color = '#86efac';
  el.textContent = SHOW_PERM_PW ? MY_PERM_PW : '••••••••';
}}
function togglePermPw() {{ SHOW_PERM_PW = !SHOW_PERM_PW; renderPermPw(); }}
function copyPermPw() {{
  if (!MY_PERM_PW) {{ openPwModal(); return; }}
  copyText(MY_PERM_PW, 'رمز ثابت کپی شد');
}}
async function rotatePassword() {{
  const r = await fetch('/local/password', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{action:'rotate'}})}});
  if (r.ok) {{ renderStatus(await r.json(), false); toast('رمز یک‌بارمصرف جدید ساخته شد'); }}
}}
function openPwModal() {{
  document.getElementById('customPwInput').value = MY_PERM_PW || '';
  document.getElementById('pwModal').classList.remove('hidden');
  document.getElementById('customPwInput').focus();
}}
async function saveCustomPw() {{
  const pw = document.getElementById('customPwInput').value.trim();
  if (!pw) {{ return clearCustomPw(); }}
  if (pw.length < 4) {{ toast('رمز باید حداقل ۴ کاراکتر باشد'); return; }}
  const r = await fetch('/local/password', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{action:'set_perm', password: pw}})}});
  if (r.ok) {{
    renderStatus(await r.json(), false);
    document.getElementById('pwModal').classList.add('hidden');
    toast('رمز ثابت ذخیره شد (رمز یک‌بارمصرف هم فعال است)');
  }}
}}
async function clearCustomPw() {{
  const r = await fetch('/local/password', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{action:'clear_perm'}})}});
  if (r.ok) {{
    renderStatus(await r.json(), false);
    document.getElementById('pwModal').classList.add('hidden');
    toast('رمز ثابت حذف شد');
  }}
}}
async function toggleFav(pid, label) {{
  const r = await fetch('/local/favorites/toggle', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{public_id: pid, label}})}});
  if (r.ok) renderStatus(await r.json(), false);
}}
async function deleteRecent(pid) {{
  const r = await fetch('/local/recent/delete', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{public_id: pid}})}});
  if (r.ok) renderStatus(await r.json(), false);
}}
async function installAsService() {{
  const btn = document.getElementById('btnInstall');
  btn.textContent = 'در حال نصب (تأیید UAC)...'; btn.disabled = true;
  try {{
    const r = await fetch('/local/service/install', {{method:'POST'}});
    const d = await r.json();
    if (!r.ok) {{ toast((d.error && d.error.message) || 'نصب ناموفق بود'); }}
    else {{ renderStatus(d, false); toast('نصب و اجرای سرویس با موفقیت انجام شد!'); }}
  }} catch (e) {{ toast(e.message); }}
  finally {{ btn.textContent = 'نصب'; btn.disabled = false; }}
}}
async function serviceAction(action) {{
  toast('در حال اجرای دستور سرویس (در صورت نیاز UAC را تأیید کنید)...');
  const r = await fetch('/local/service/control', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{action}})}});
  const d = await r.json();
  if (!r.ok) toast((d.error && d.error.message) || 'خطا');
  else {{ renderStatus(d, false); toast('عملیات سرویس انجام شد'); }}
}}
async function uninstallService() {{
  if (!confirm('آیا از حذف سرویس NRRemoteService مطمئن هستید؟')) return;
  const r = await fetch('/local/service/uninstall', {{method:'POST'}});
  const d = await r.json();
  if (!r.ok) toast((d.error && d.error.message) || 'خطا');
  else {{ renderStatus(d, false); toast('سرویس حذف شد (حالت پرتابل)'); }}
}}
async function saveConfig() {{
  const out = document.getElementById('cfgOut');
  out.className = 'warn'; out.textContent = 'در حال ذخیره...';
  const scheme = document.getElementById('cfgScheme').value || 'https';
  const host = (document.getElementById('cfgHost').value || '192.168.0.1').trim().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  const port = (document.getElementById('cfgPort').value || '4444').trim();
  const fullUrl = host.includes(':') ? (scheme + '://' + host) : (scheme + '://' + host + ':' + port);
  try {{
    const r = await fetch('/local/save-config', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      server_url: fullUrl,
      allow_insecure_tls: document.getElementById('cfgInsecure').checked
    }})}});
    const d = await r.json();
    renderStatus(d, true);
    out.className = d.presence === 'live' ? 'ok' : 'err';
    out.textContent = d.presence === 'live' ? 'ذخیره شد و متصل است.' : 'ذخیره شد (اتصال ناموفق)';
  }} catch (e) {{ out.className = 'err'; out.textContent = e.message; }}
}}
async function respondIncoming(accept) {{
  if (!CURRENT_PENDING) return;
  const p = CURRENT_PENDING;
  document.getElementById('incomingBox').classList.add('hidden');
  try {{
    await fetch('/local/session-respond', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      session_id: p.session_id, supportee_token: p.supportee_token, accept
    }})}});
    loadStatus();
  }} catch {{}}
}}
async function stopSharing() {{
  await fetch('/local/share-stop', {{method:'POST'}}).catch(()=>{{}});
  loadStatus();
}}
function applyZoom() {{
  const z = document.getElementById('zoom').value;
  document.getElementById('viewerZoom').value = z;
  const img = document.getElementById('remoteScreen');
  if (z === 'Fit') {{ img.style.maxWidth = '100%'; img.style.maxHeight = '100%'; img.style.width = 'auto'; }}
  else {{ img.style.maxWidth = 'none'; img.style.maxHeight = 'none'; img.style.width = z; }}
}}
function submitConnectPw() {{
  const pw = (document.getElementById('modalPeerPw').value || '').trim();
  document.getElementById('peerPassword').value = pw;
  document.getElementById('connectPwModal').classList.add('hidden');
  connectPeer(true);
}}
function closeConnectPw(manual) {{
  document.getElementById('connectPwModal').classList.add('hidden');
  if (manual) {{
    document.getElementById('peerPassword').value = '';
    connectPeer(true);
  }}
}}
async function connectPeer(skipPwModal) {{
  const headers = {{'Content-Type':'application/json'}};
  if (TOKEN) headers['Authorization'] = 'Bearer ' + TOKEN;
  const pid = document.getElementById('peerId').value.replace(/\D/g, '');
  if (pid.length !== 12) {{
    const connOut = document.getElementById('connOut');
    connOut.className = 'err'; connOut.textContent = 'شناسه مقصد باید دقیقاً ۱۲ رقم باشد.';
    return;
  }}
  const proto = document.getElementById('protocol').value;
  const apw = (document.getElementById('peerPassword').value || '').trim();
  const connOut = document.getElementById('connOut');
  connOut.className = 'muted'; connOut.textContent = 'در حال برقراری اتصال...';
  try {{
    const r = await fetch('/local/session-request', {{method:'POST', headers, body:JSON.stringify({{
      target_public_id: pid, quality: quality.value, protocol: proto, access_password: apw
    }})}});
    const d = await r.json();
    if (!r.ok) {{
      const code = (d.error && d.error.code) || '';
      const msg = (d.error && d.error.message) || 'خطا';
      connOut.className = 'err'; connOut.textContent = msg;
      if (code === 'PASSWORD_INVALID' || (r.status === 403 && !skipPwModal)) {{
        document.getElementById('connectPwMsg').textContent = 'رمز عبور نادرست است! رمز یک‌بارمصرف یا ثابت مقصد را دوباره وارد کنید یا تأیید دستی بزنید:';
        document.getElementById('modalPeerPw').value = '';
        document.getElementById('connectPwModal').classList.remove('hidden');
        document.getElementById('modalPeerPw').focus();
      }}
      return;
    }}
    connOut.className = 'ok';
    connOut.textContent = (d.auto_accepted ? 'ورود خودکار با رمز تأیید شد' : 'درخواست ارسال شد') + ' | Session: ' + d.session_id.slice(0,10);
    openViewer(d.session_id, d.supporter_token, d.target_public_id, d.protocol || proto, !!d.auto_accepted);
    loadStatus();
  }} catch (e) {{
    connOut.className = 'err'; connOut.textContent = e.message;
  }}
}}
function connectUserDirect(pid) {{
  if (!pid) return;
  document.getElementById('peerId').value = pid;
  const apw = (document.getElementById('peerPassword').value || '').trim();
  if (!apw) {{
    document.getElementById('connectPwMsg').textContent = 'برای اتصال به ' + fmtId(pid) + ' رمز مقصد را وارد کنید (یا «درخواست تأیید دستی» را بزنید):';
    document.getElementById('modalPeerPw').value = '';
    document.getElementById('connectPwModal').classList.remove('hidden');
    document.getElementById('modalPeerPw').focus();
    return;
  }}
  connectPeer(true);
}}
function renderP2pBadge(d) {{
  const b = document.getElementById('viewerP2pBadge');
  if (!b) return;
  const mode = d.mode || 'p2p_probing';
  const rtt = d.rtt_ms || 0;
  P2P_DIRECT = !!d.connected;
  if (mode === 'direct_lan') {{ b.className = 'pill svc'; b.textContent = 'P2P مستقیم LAN' + (rtt ? ' • ' + rtt + 'ms' : ''); }}
  else if (mode === 'direct_udp') {{ b.className = 'pill svc'; b.textContent = 'P2P مستقیم NAT' + (rtt ? ' • ' + rtt + 'ms' : ''); }}
  else if (mode === 'relay_fallback') {{ b.className = 'pill'; b.textContent = 'رله امن (Fallback)'; }}
  else {{ b.className = 'pill'; b.textContent = 'در حال مذاکره P2P...'; }}
  if (VIEW_SESSION && VIEW_SESSION.proto === 'rdp' && d.rdp_local_port > 0) {{
    const out = document.getElementById('rdpOut');
    if (out) {{
      out.className = 'ok';
      out.textContent = (d.rdp_status || ('تونل روی 127.0.0.1:' + d.rdp_local_port)) + ' • ↑' + Math.round((d.rdp_bytes_tx||0)/1024) + 'KB ↓' + Math.round((d.rdp_bytes_rx||0)/1024) + 'KB';
    }}
  }}
}}
async function pollP2pStatus() {{
  if (!VIEW_SESSION) return;
  try {{
    const r = await fetch('/local/session-p2p-status?session_id=' + encodeURIComponent(VIEW_SESSION.sid), {{cache:'no-store'}});
    if (r.ok) renderP2pBadge(await r.json());
  }} catch {{}}
}}
function openViewer(sid, tok, targetPid, proto, autoAccepted) {{
  VIEW_SESSION = {{ sid, tok, targetPid, proto: proto || 'video_stream' }};
  FRAME_SEQ = 0; P2P_FRAME_SEQ = 0; P2P_DIRECT = false; INPUT_BUF = [];
  window.__fpsCount = 0; window.__fpsTs = Date.now(); window.__lastFps = 0;
  document.getElementById('viewerQuality').value = document.getElementById('quality').value;
  document.getElementById('viewerProtocol').value = VIEW_SESSION.proto;
  document.getElementById('viewerTitle').textContent = 'اتصال به ' + fmtId(targetPid);
  document.getElementById('viewerStatus').className = autoAccepted ? 'ok' : 'warn';
  document.getElementById('viewerStatus').textContent = autoAccepted ? 'تأیید خودکار با رمز' : 'در انتظار تأیید دستگاه مقصد...';
  document.getElementById('viewerP2pBadge').className = 'pill';
  document.getElementById('viewerP2pBadge').textContent = 'در حال مذاکره P2P...';
  document.getElementById('viewerStats').textContent = VIEW_SESSION.proto;
  document.getElementById('remoteScreen').classList.add('hidden');
  document.getElementById('viewerWait').classList.remove('hidden');
  document.getElementById('viewerWait').textContent = autoAccepted ? 'در حال دریافت تصویر...' : 'در انتظار تأیید طرف مقابل برای اشتراک صفحه...';
  document.getElementById('viewerModal').classList.remove('hidden');
  applyZoom();
  fetch('/local/session-p2p-start', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{session_id: sid, token: tok}})}}).catch(()=>{{}});
  if (P2P_TIMER) clearInterval(P2P_TIMER);
  P2P_TIMER = setInterval(pollP2pStatus, 1000);
  activateViewerTransport();
}}
function activateViewerTransport() {{
  if (VIEW_TIMER) {{ clearTimeout(VIEW_TIMER); VIEW_TIMER = null; }}
  if (STATUS_TIMER) {{ clearInterval(STATUS_TIMER); STATUS_TIMER = null; }}
  STREAM_ACTIVE = false;
  document.getElementById('rdpPanel').classList.add('hidden');
  if (!VIEW_SESSION) return;
  if (VIEW_SESSION.proto === 'rdp') {{
    document.getElementById('remoteScreen').classList.add('hidden');
    document.getElementById('viewerWait').classList.add('hidden');
    document.getElementById('rdpPanel').classList.remove('hidden');
    document.getElementById('viewerStatus').className = 'ok';
    document.getElementById('viewerStatus').textContent = 'حالت RDP (تونل NAT/P2P) آماده';
    document.getElementById('rdpOut').className = 'muted';
    document.getElementById('rdpOut').textContent = 'روی دکمه «شروع تونل RDP و اجرای mstsc.exe» کلیک کنید.';
  }} else if (VIEW_SESSION.proto === 'video_stream') {{
    pollStreamStatus();
    STATUS_TIMER = setInterval(pollStreamStatus, 1000);
    pollP2pFrameLoop();
  }} else {{
    pollFrameLoop();
  }}
}}
async function startRdpTunnel() {{
  const out = document.getElementById('rdpOut');
  if (!VIEW_SESSION) return;
  const port = parseInt(document.getElementById('rdpTunnelPort').value.trim() || '3390', 10) || 3390;
  out.className = 'warn'; out.textContent = 'در حال ایجاد تونل رمزنگاری‌شده RDP...';
  try {{
    const r = await fetch('/local/rdp-tunnel-start', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      session_id: VIEW_SESSION.sid, token: VIEW_SESSION.tok, port, launch: true
    }})}});
    const d = await r.json();
    if (!r.ok) {{ out.className = 'err'; out.textContent = (d.error && d.error.message) || 'خطا'; return; }}
    document.getElementById('rdpTunnelPort').value = String(d.port);
    out.className = 'ok';
    out.textContent = 'تونل روی ' + d.target + ' آماده شد' + (d.launched ? ' و mstsc.exe اجرا شد.' : '');
  }} catch (e) {{ out.className = 'err'; out.textContent = e.message; }}
}}
async function launchRdp() {{
  const out = document.getElementById('rdpOut');
  const host = document.getElementById('rdpHost').value.trim();
  const port = document.getElementById('rdpPort').value.trim() || '3389';
  if (!host) {{ out.className = 'err'; out.textContent = 'آدرس IP مقصد را وارد کنید.'; return; }}
  const r = await fetch('/local/rdp-launch', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{host, port}})}});
  const d = await r.json();
  out.className = r.ok ? 'ok' : 'err';
  out.textContent = r.ok ? ('mstsc.exe برای ' + d.target + ' اجرا شد.') : ((d.error && d.error.message) || 'خطا');
}}
async function pollP2pFrameLoop() {{
  if (!VIEW_SESSION || VIEW_SESSION.proto !== 'video_stream') return;
  const activeSid = VIEW_SESSION.sid;
  try {{
    if (P2P_DIRECT) {{
      const r = await fetch('/local/session-p2p-frame?session_id=' + encodeURIComponent(activeSid) + '&after_seq=' + P2P_FRAME_SEQ, {{cache:'no-store'}});
      if (r.status === 200) {{
        const seq = parseInt(r.headers.get('x-nr-frame-seq') || '0', 10);
        const fw = r.headers.get('x-nr-width') || '?';
        const fh = r.headers.get('x-nr-height') || '?';
        const rtt = r.headers.get('x-nr-rtt') || '0';
        if (seq > P2P_FRAME_SEQ) P2P_FRAME_SEQ = seq;
        const blob = await r.blob();
        const objUrl = URL.createObjectURL(blob);
        const img = document.getElementById('remoteScreen');
        if (STREAM_ACTIVE) STREAM_ACTIVE = false;
        img.onload = () => {{ if (LAST_OBJ_URL) URL.revokeObjectURL(LAST_OBJ_URL); LAST_OBJ_URL = objUrl; }};
        img.src = objUrl;
        img.classList.remove('hidden');
        document.getElementById('viewerWait').classList.add('hidden');
        document.getElementById('viewerStatus').className = 'ok';
        document.getElementById('viewerStatus').textContent = 'متصل (P2P مستقیم)';
        document.getElementById('viewerStats').textContent = fw + 'x' + fh + ' | ' + Math.round(blob.size/1024) + 'KB | ' + rtt + 'ms' + (VIEW_SESSION.quality ? ' | ' + VIEW_SESSION.quality : '');
      }}
    }}
  }} catch {{}}
  if (VIEW_SESSION && VIEW_SESSION.sid === activeSid && VIEW_SESSION.proto === 'video_stream') {{
    VIEW_TIMER = setTimeout(pollP2pFrameLoop, P2P_DIRECT ? 16 : 250);
  }}
}}
async function pollStreamStatus() {{
  if (!VIEW_SESSION) return;
  try {{
    const r = await fetch('/local/session-status?session_id=' + encodeURIComponent(VIEW_SESSION.sid) + '&token=' + encodeURIComponent(VIEW_SESSION.tok), {{cache:'no-store'}});
    if (r.status === 404) {{ clearInterval(STATUS_TIMER); STATUS_TIMER = null; return; }}
    const d = await r.json();
    const vs = document.getElementById('viewerStatus');
    if (d.state === 'ended' || d.state === 'rejected') {{
      vs.className = 'err'; vs.textContent = d.state === 'rejected' ? 'درخواست رد شد.' : 'نشست پایان یافت.';
      document.getElementById('viewerWait').textContent = vs.textContent;
      clearInterval(STATUS_TIMER); STATUS_TIMER = null; return;
    }}
    if (d.state === 'active') {{
      if (P2P_DIRECT) {{ vs.className = 'ok'; vs.textContent = 'متصل (P2P مستقیم)'; return; }}
      vs.className = 'ok'; vs.textContent = 'متصل (رله امن)';
      if (!STREAM_ACTIVE) {{
        STREAM_ACTIVE = true;
        const img = document.getElementById('remoteScreen');
        img.src = '/local/session-stream?session_id=' + encodeURIComponent(VIEW_SESSION.sid) + '&token=' + encodeURIComponent(VIEW_SESSION.tok) + '&_=' + Date.now();
        img.classList.remove('hidden');
        document.getElementById('viewerWait').classList.add('hidden');
      }}
      if (d.frame_width && d.frame_height) {{
        document.getElementById('viewerStats').textContent = d.frame_width + 'x' + d.frame_height + ' | #' + (d.frame_seq||0);
      }}
    }}
  }} catch {{}}
}}
async function changeViewerProtocol(p) {{
  document.getElementById('protocol').value = p;
  if (!VIEW_SESSION) return;
  VIEW_SESSION.proto = p;
  document.getElementById('remoteScreen').src = '';
  await fetch('/local/session-protocol', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
    session_id: VIEW_SESSION.sid, token: VIEW_SESSION.tok, protocol: p
  }})}}).catch(()=>{{}});
  activateViewerTransport();
}}
async function changeViewerQuality(q) {{
  document.getElementById('quality').value = q;
  if (!VIEW_SESSION) return;
  VIEW_SESSION.quality = q;
  try {{
    const r = await fetch('/local/session-quality', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      session_id: VIEW_SESSION.sid, token: VIEW_SESSION.tok, quality: q
    }})}});
    if (r.ok) toast('کیفیت به‌صورت زنده تغییر کرد: ' + q);
    else toast('خطا در تغییر کیفیت');
  }} catch {{ toast('خطا در ارتباط با سرور'); }}
}}
async function pollFrameLoop() {{
  if (!VIEW_SESSION) return;
  const activeSid = VIEW_SESSION.sid;
  let nextDelay = 15;
  try {{
    const useP2p = P2P_DIRECT;
    const url = useP2p
      ? '/local/session-p2p-frame?session_id=' + encodeURIComponent(activeSid) + '&after_seq=' + P2P_FRAME_SEQ
      : '/local/session-frame?session_id=' + encodeURIComponent(activeSid) + '&token=' + encodeURIComponent(VIEW_SESSION.tok) + '&after_seq=' + FRAME_SEQ;
    const r = await fetch(url, {{cache:'no-store'}});
    if (!VIEW_SESSION || VIEW_SESSION.sid !== activeSid) return;
    if (r.status === 200) {{
      const seq = parseInt(r.headers.get('x-nr-frame-seq') || '0', 10);
      if (useP2p && seq > P2P_FRAME_SEQ) P2P_FRAME_SEQ = seq;
      if (!useP2p && seq > FRAME_SEQ) FRAME_SEQ = seq;
      const blob = await r.blob();
      const objUrl = URL.createObjectURL(blob);
      const img = document.getElementById('remoteScreen');
      img.onload = () => {{ if (LAST_OBJ_URL) URL.revokeObjectURL(LAST_OBJ_URL); LAST_OBJ_URL = objUrl; }};
      img.src = objUrl;
      img.classList.remove('hidden');
      document.getElementById('viewerWait').classList.add('hidden');
      document.getElementById('viewerStatus').className = 'ok';
      document.getElementById('viewerStatus').textContent = useP2p ? 'متصل (P2P VNC)' : 'متصل (VNC)';
      document.getElementById('viewerStats').textContent = (r.headers.get('x-nr-width')||'?') + 'x' + (r.headers.get('x-nr-height')||'?') + ' | ' + Math.round(blob.size/1024) + 'KB' + (VIEW_SESSION.quality ? ' | ' + VIEW_SESSION.quality : '');
    }} else if (useP2p) {{ nextDelay = 25; }}
    else if (r.status === 404 || r.headers.get('x-nr-state') === 'ended') {{
      document.getElementById('viewerStatus').className = 'err';
      document.getElementById('viewerStatus').textContent = 'نشست پایان یافت.';
      return;
    }} else if (r.headers.get('x-nr-state') !== 'active') {{ nextDelay = 300; }}
  }} catch {{ nextDelay = 250; }}
  if (VIEW_SESSION && VIEW_SESSION.sid === activeSid) VIEW_TIMER = setTimeout(pollFrameLoop, nextDelay);
}}
async function closeViewer() {{
  if (VIEW_TIMER) {{ clearTimeout(VIEW_TIMER); VIEW_TIMER = null; }}
  if (STATUS_TIMER) {{ clearInterval(STATUS_TIMER); STATUS_TIMER = null; }}
  if (P2P_TIMER) {{ clearInterval(P2P_TIMER); P2P_TIMER = null; }}
  P2P_DIRECT = false; STREAM_ACTIVE = false;
  document.getElementById('remoteScreen').src = '';
  if (VIEW_SESSION) {{
    await fetch('/local/session-end', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      session_id: VIEW_SESSION.sid, token: VIEW_SESSION.tok
    }})}}).catch(()=>{{}});
    VIEW_SESSION = null;
  }}
  document.getElementById('viewerModal').classList.add('hidden');
}}
function queueInput(ev) {{ if (!VIEW_SESSION) return; INPUT_BUF.push(ev); flushInput(); }}
let FLUSHING_INPUT = false;
async function flushInput() {{
  if (!VIEW_SESSION || FLUSHING_INPUT || INPUT_BUF.length === 0) return;
  FLUSHING_INPUT = true;
  const events = INPUT_BUF.splice(0, 30);
  try {{
    await fetch('/local/session-input', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      session_id: VIEW_SESSION.sid, token: VIEW_SESSION.tok, events
    }})}});
  }} catch {{}}
  finally {{ FLUSHING_INPUT = false; if (INPUT_BUF.length > 0) setTimeout(flushInput, 40); }}
}}
function imgNormXY(e) {{
  const rect = document.getElementById('remoteScreen').getBoundingClientRect();
  return {{
    x: Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width))),
    y: Math.max(0, Math.min(1, (e.clientY - rect.top) / Math.max(1, rect.height)))
  }};
}}
const rImg = document.getElementById('remoteScreen');
rImg.addEventListener('mousemove', e => {{ const now = Date.now(); if (now - LAST_MOVE < 25) return; LAST_MOVE = now; const p = imgNormXY(e); queueInput({{type:'move', x:p.x, y:p.y}}); }});
rImg.addEventListener('mousedown', e => {{ e.preventDefault(); document.getElementById('viewerStage').focus(); const p = imgNormXY(e); queueInput({{type:'down', x:p.x, y:p.y, button:e.button}}); }});
rImg.addEventListener('mouseup', e => {{ const p = imgNormXY(e); queueInput({{type:'up', x:p.x, y:p.y, button:e.button}}); }});
rImg.addEventListener('contextmenu', e => e.preventDefault());
rImg.addEventListener('wheel', e => {{ e.preventDefault(); queueInput({{type:'wheel', delta: e.deltaY < 0 ? 120 : -120}}); }}, {{passive:false}});
const vStage = document.getElementById('viewerStage');
vStage.addEventListener('keydown', e => {{ if (!VIEW_SESSION) return; e.preventDefault(); queueInput({{type:'key', vk: e.keyCode || 0, down:true}}); }});
vStage.addEventListener('keyup', e => {{ if (!VIEW_SESSION) return; queueInput({{type:'key', vk: e.keyCode || 0, down:false}}); }});

function setAdminFilter(f) {{ ADMIN_FILTER = f; renderAdminUsers(); }}
function renderAdminUsers() {{
  const box = document.getElementById('adminUsers');
  const badge = document.getElementById('adminUsersBadge');
  if (!box) return;
  const q = (document.getElementById('searchBox').value || '').trim().toLowerCase();
  const all = ADMIN_USERS_CACHE || [];
  const liveCount = all.filter(u => u.presence === 'live').length;
  if (badge) {{ badge.className = liveCount > 0 ? 'ok' : 'warn'; badge.textContent = 'آنلاین: ' + liveCount + ' / کل: ' + all.length; }}
  let shown = ADMIN_FILTER === 'live' ? all.filter(u => u.presence === 'live') : all;
  if (q) shown = shown.filter(u => String(u.full_name||'').toLowerCase().includes(q) || String(u.email||'').toLowerCase().includes(q) || String(u.public_id||'').includes(q));
  if (shown.length === 0) {{
    box.innerHTML = TOKEN ? renderEmpty(ADMIN_FILTER === 'live' ? 'کاربر آنلاینی یافت نشد' : 'کاربری یافت نشد', '') : renderEmpty('ابتدا وارد حساب مدیر شوید', 'از تب «حساب» وارد شوید تا لیست کاربران شما نمایش داده شود.');
    return;
  }}
  box.innerHTML = '<table><thead><tr><th>نام</th><th>ایمیل</th><th>شناسه ۱۲ رقمی</th><th>وضعیت</th><th>عملیات</th></tr></thead><tbody>' +
    shown.map(u => '<tr><td>' + esc(u.full_name||'—') + '</td><td style="direction:ltr;text-align:right">' + esc(u.email||'—') + '</td><td><code>' + esc(fmtId(u.public_id)) + '</code></td><td><span class="' + (u.presence==='live'?'ok':'muted') + '">' + (u.presence==='live'?'آنلاین':'آفلاین') + '</span></td><td><button class="' + (u.presence==='live'?'btn-ok':'btn-sec') + '" onclick="connectUserDirect(\'' + esc(u.public_id) + '\')">اتصال</button></td></tr>').join('') + '</tbody></table>';
}}
async function login() {{
  const out = document.getElementById('authOut');
  out.className = 'muted'; out.textContent = 'در حال ورود...';
  try {{
    const r = await fetch('/local/login', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      identifier: email.value, password: pass.value, device_fingerprint: 'nr-desktop'
    }})}});
    const d = await r.json();
    if (!r.ok) {{ out.className = 'err'; out.textContent = (d.error && d.error.message) || 'خطا در ورود'; return; }}
    TOKEN = d.access_token;
    const role = (d.account && d.account.role) || '';
    document.getElementById('btnLogout').classList.remove('hidden');
    out.className = 'ok'; out.textContent = 'ورود موفق: ' + ((d.account && d.account.email) || email.value);
    if (['admin','reseller','root_admin'].includes(role)) {{
      loadUsers();
      if (ADMIN_TIMER) clearInterval(ADMIN_TIMER);
      ADMIN_TIMER = setInterval(loadUsers, 4000);
      switchTab('users');
    }}
    loadStatus();
  }} catch (e) {{ out.className = 'err'; out.textContent = e.message; }}
}}
async function logoutClient() {{
  TOKEN = '';
  if (ADMIN_TIMER) {{ clearInterval(ADMIN_TIMER); ADMIN_TIMER = null; }}
  document.getElementById('btnLogout').classList.add('hidden');
  document.getElementById('authOut').textContent = 'خارج شدید (حالت مهمان فعال شد).';
  const r = await fetch('/local/logout', {{method:'POST'}});
  renderStatus(await r.json(), false);
}}
async function registerAcc() {{
  const out = document.getElementById('authOut');
  out.className = 'muted'; out.textContent = 'در حال ثبت‌نام...';
  const r = await fetch('/local/register', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
    full_name: regName.value, email: email.value, password: pass.value, admin_security_code: regAdminCode.value
  }})}});
  const d = await r.json();
  if (!r.ok) {{ out.className = 'err'; out.textContent = (d.error && d.error.message) || 'خطا'; return; }}
  out.className = 'ok';
  out.textContent = (d.message || 'ثبت‌نام انجام شد.') + ' کد ۶ رقمی را وارد کنید.' + (d.dev_otp ? (' (کد تست: ' + d.dev_otp + ')') : '');
}}
async function verifyEmailClient() {{
  const out = document.getElementById('authOut');
  const r = await fetch('/local/verify-email', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
    email: email.value, code: verifyCode.value
  }})}});
  const d = await r.json();
  if (!r.ok) {{ out.className = 'err'; out.textContent = (d.error && d.error.message) || 'کد نامعتبر است'; return; }}
  out.className = 'ok'; out.textContent = (d.message || 'ایمیل تأیید شد.') + (d.public_id ? (' | شناسه: ' + d.public_id) : '');
  loadStatus();
}}
async function loadUsers() {{
  if (!TOKEN) return;
  try {{
    const r = await fetch('/local/users', {{cache:'no-store', headers:{{'Authorization':'Bearer '+TOKEN}}}});
    if (r.ok) {{ ADMIN_USERS_CACHE = (await r.json()).items || []; renderAdminUsers(); }}
  }} catch {{}}
}}
async function checkUpdate() {{
  const r = await fetch('/local/check-update');
  const d = await r.json();
  if (!r.ok) {{ toast((d.error && d.error.message) || 'خطا در بررسی آپدیت'); return; }}
  toast(d.update_available ? ('نسخه جدید موجود است: ' + d.latest.version) : 'شما روی آخرین نسخه هستید.');
}}
loadStatus();
setInterval(loadStatus, 2500);
</script>
</body>
</html>"##,
        ver = env!("CARGO_PKG_VERSION"),
    )
}
