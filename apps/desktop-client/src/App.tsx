export function App() {
  return (
    <main style={{ fontFamily: 'system-ui, Tahoma, sans-serif', padding: '2rem', lineHeight: 1.8 }}>
      <h1>NR Desktop Client</h1>
      <p>اسکلت رابط دسکتاپ (Tauri + React) متصل به سرویس محلی <code>nr-service</code>.</p>
      <ul>
        <li>حالت کاربر (User Mode): شناسه ۱۲ رقمی، اتصال P2P/Relay، دسترسی بدون حضور</li>
        <li>حالت مدیر (Admin Mode): فهرست کاربران زنده، سهمیه مصرف‌شده، مدیریت نشست‌ها</li>
      </ul>
    </main>
  );
}
