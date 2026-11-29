# 👑 BAD_KING All-in-One God Cloudflare Panel, Multi-Location Engine & Sales Bot

[![Developer](https://img.shields.io/badge/Developer-Danial%20Shahraki%20(BAD__KING)-00ffc8?style=for-the-badge)](https://github.com/badking-daniyal)
[![Website](https://img.shields.io/badge/Website-badking.ir-8338ec?style=for-the-badge)](https://badking.ir)
[![Platform](https://img.shields.io/badge/Cloudflare-Workers%20%2B%20KV-ff006e?style=for-the-badge)](https://workers.cloudflare.com)

یک پنل مدیریتی، سابسکریپشن وب گرافیکی، استودیوی کدنویسی قالب کانفیگ، سیستم چندلوکیشن و ربات فروش یکپارچه (بله و تلگرام) که **۱۰۰٪ رایگان و بدون نیاز به سرور خارجی** روی **Cloudflare Workers + Cloudflare KV** اجرا می‌شود.

---

## 👨‍💻 توسعه‌دهنده و سازنده (Developer & Creator)

- **نام و لقب:** دانیال شهرکی (`◆ BAD_KING ◆`)
- **گیت‌هاب رسمی:** [github.com/badking-daniyal](https://github.com/badking-daniyal)
- **وب‌سایت و پشتیبانی:** [badking.ir](https://badking.ir)

---

## ✨ امکانات کلیدی و قابلیت‌های گاد

1. **پنل وب گرافیکی و امن (Admin God Dashboard):**
   - سیستم ورود امن با نشست `HttpOnly` (نام کاربری و رمز پیش‌فرض اولیه: `admin` / `admin` — بلافاصله از داخل پنل قابل تغییر است).
   - صدور سریع اشتراک برای کاربران، مدیریت کاربران، تغییر موجودی کیف پول، بازنشانی توکن ساب و مسدودسازی.
   - تایید یا رد آنی رسیدهای کارت‌به‌کارت از داخل پنل وب و ربات.
   - بکاپ و بازیابی کامل تنظیمات، لوکیشن‌ها، بسته‌ها و تخفیف‌ها با فرمت `JSON`.
2. **صفحه برنامه‌نویسی گاد (BAD_KING Code & Template Studio):**
   - ویرایشگر کد تیره و نئونی با شماره‌گذاری خطوط و درج یک‌کلیکی متغیرها (`{UUID}`، `{HOST}`، `{PORT}`، `{WG_PORT}`، `{OVPN_PORT}`، `{SNI}`، `{TRANSPORT}`، `{PATH}` و...).
   - تست زنده و تولید پیش‌نمایش لحظه‌ای برای **V2Ray**، **WireGuard** و **OpenVPN**.
3. **مدیریت نامحدود لوکیشن‌ها و پورت‌ها (Multi-Location & Port Control):**
   - بیش از ۱۰ لوکیشن پیش‌فرض بین‌المللی با امکان افزودن، حذف و تغییر وضعیت نامحدود لوکیشن جدید.
   - تغییر پورت‌های V2Ray، WireGuard، OpenVPN، دامنه/هاست، Transport (`ws`, `grpc`, `tcp`, `xhttp`)، امنیت (`tls`, `reality`, `none`)، `SNI` و `Path` مستقیماً از داخل وب‌پنل و ربات.
4. **سابسکریپشن وب گرافیکی (`/sub/<token>/web`) + لینک ساب استاندارد (`/sub/<token>`):**
   - نمایش گرافیکی حجم باقی‌مانده، اعتبار روزانه، موجودی کیف پول، اطلاعیه مدیریت، لیست لوکیشن‌های آنلاین، کپی تک‌کلیکی کانفیگ‌ها، نمایش **QR Code**، دانلود فایل‌های `.conf` و `.ovpn` و خرید/شارژ مستقیم از وب.
5. **ربات فروش فول‌گاد برای بله (Bale) و تلگرام (Telegram):**
   - کیف پول تومانی، کارت‌به‌کارت + ارسال اسکرین‌شات رسید، کد تخفیف درصدی، عضویت اجباری، ارسال دستی ساب و آمار فروش لحظه‌ای.

---

## 🚀 آموزش نصب سریع در ۳ دقیقه

1. وارد داشبورد **Cloudflare** شوید و از بخش **Workers & Pages -> KV** یک Namespace رایگان با نام `BADKING_KV` بسازید.
2. یک Worker جدید بسازید، کد فایل `worker.js` را داخل آن قرار دهید و **Deploy** کنید.
3. در تنظیمات Worker بخش **Bindings**، متغیر KV با نام دقیق `BADKING_KV` را متصل کنید.
4. آدرس Worker خود را باز کنید، با `admin` / `admin` وارد شوید، رمز عبور را تغییر دهید، توکن ربات و آیدی عددی مالک را ثبت کنید و دکمه ذخیره + ست کردن Webhook را بزنید.

---

## 📄 لایسنس

این پروژه با مجوز **MIT** منتشر شده است. در صورت استفاده یا توسعه، نام سازنده (**دانیال شهرکی - BAD_KING**) و لینک [github.com/badking-daniyal](https://github.com/badking-daniyal) را حفظ کنید.
