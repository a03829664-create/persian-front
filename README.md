# پرشین فرانت

بازی استراتژی جهانی در مرورگر، با نقشه‌ی کشورها و استان‌های واقعی (داده‌ی Natural Earth، مالکیت عمومی).

- **بازی:** `play.html` (یک فایل، بدون نیاز به اینترنت برای نقشه)
- **صفحه‌ی اصلی:** `index.html`، **راهنما:** `help.html`، **تغییرات:** `news.html`
- **سرور حساب و مدیریت:** پوشه‌ی `server/` (Node.js + PostgreSQL روی Render)

## شروع سریع
1. بازی را در مرورگر باز کن: `play.html`
2. برای حساب و مدیریت، سرور را طبق `DEPLOYMENT_GUIDE.md` راه‌اندازی کن.
3. مالک را طبق `OWNER_RECOVERY.md` بساز.

## مستندات
- `MASTER_PROJECT_CONTEXT.md`: خلاصه‌ی کامل پروژه و وضعیت فعلی
- `PROJECT_ARCHITECTURE.md`: ساختار کد و سرور
- `DEPLOYMENT_GUIDE.md`: راه‌اندازی سرور و سایت
- `OWNER_RECOVERY.md`: ساخت و بازیابی دسترسی مالک
- `DATABASE_BACKUP_GUIDE.md`: پشتیبان‌گیری از پایگاه داده
- `ENVIRONMENT_VARIABLES.md`: متغیرهای محیطی
- `TROUBLESHOOTING.md`: رفع مشکل‌های رایج
- `CHANGELOG.md`: تاریخچه‌ی نسخه‌ها

## اجرای محلی (برای توسعه)
```
cd server
npm test          # تست‌های سرور (نیاز به Node 22.5+)
```
برای اجرای سرور روی کامپیوتر: `node server.js` (با SQLite در `server/data.sqlite`).

© همه‌ی حقوق محفوظ است. کپی، بازنشر، ویرایش یا استفاده‌ی تجاری بدون اجازه‌ی کتبی سازنده ممنوع است.
