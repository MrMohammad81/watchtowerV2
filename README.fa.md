<div dir="rtl" align="right">

<div align="center">

# 🛡️ Watchtower

**کشف زیردامنه‌ها و شبکه‌ها همراه با پایش تغییرات، در یک رابط وب**

تمام زیردامنه‌های شرکت‌هایی را که پایش می‌کنید پیدا کنید، وضعیت دسترس‌پذیری آن‌ها را ببینید و به‌محض شناسایی مورد جدید یا تغییر در دارایی‌ها مطلع شوید.

</div>

---

[![Persion](https://img.shields.io/badge/Language-%D9%81%D8%A7%D8%B1%D8%B3%DB%8C-green?style=for-the-badge)](README.fa.md) [![English](https://img.shields.io/badge/Language-English-blue?style=for-the-badge)](README.md)

## فهرست مطالب

- [قابلیت کلی برنامه](#-قابلیت-کلی-برنامه)
- [شناسایی شبکه](#-شناسایی-شبکه)
- [ویژگی‌ها](#-ویژگیها)
- [رابط وب](#-رابط-وب)
- [منابع داده](#-منابع-داده)
- [ابزارها و کتابخانه‌ها](#-ابزارها-و-کتابخانهها)
- [نصب](#-نصب)
- [اجرای اولیه](#-اجرای-اولیه)
- [استفاده از Watchtower](#-استفاده-از-watchtower)
- [خط فرمان](#-خط-فرمان)
- [اعلان‌ها](#-اعلانها)
- [به‌روزرسانی](#-بهروزرسانی)
- [امنیت و HTTPS](#-امنیت-و-https)
- [فایل‌ها، داده‌ها و پشتیبان‌گیری](#-فایلها-دادهها-و-پشتیبانگیری)
- [عیب‌یابی](#-عیبیابی)
- [ساختار پروژه](#-ساختار-پروژه)
- [آزمون‌ها](#-آزمونها)
- [سازنده](#-سازنده)

---

## 🔎 قابلیت کلی برنامه

در Watchtower شرکت‌ها را تعریف می‌کنید و برای هر شرکت یک یا چند دامنه ثبت می‌کنید. برنامه برای هر دامنه:

1. زیردامنه‌ها را از ۱۰ منبع غیرفعال و همچنین از طریق DNS brute force جمع‌آوری می‌کند.
2. نام‌ها را با `massdns` و `dnsx` بررسی و موارد در دسترس را با `httpx` ارزیابی می‌کند؛ از جمله کد وضعیت، عنوان صفحه، فناوری‌ها و اندازه صفحه.
3. نتایج را در MongoDB ذخیره می‌کند.
4. نتایج را با اسکن قبلی مقایسه می‌کند و زیردامنه‌های جدید یا تغییرات وضعیت، عنوان، فناوری‌ها و یافته‌های DNS brute force را از طریق Telegram یا Discord اطلاع می‌دهد.

همه‌چیز از طریق رابط وب مدیریت می‌شود. اسکن می‌تواند روزانه به‌صورت خودکار یا با فشردن دکمه **Run scan** اجرا شود.

```text
targets.yml ─► منابع + brute force ─► بررسی DNS ─► httpx ─► MongoDB ─► تغییرات ─► Telegram / Discord
```

## 🛰️ شناسایی شبکه

برای هر شرکت می‌توانید شبکه‌ها را نیز تعریف کنید: IP تکی، محدوده‌های CIDR در IPv4 و IPv6 و ASN. شناسایی شبکه مستقل از اسکن دامنه است و قفل اجرا، زمان‌بندی و داده‌های جداگانه دارد. این بخش در رابط کاربری با رنگ بنفش نمایش داده می‌شود.

```text
scope ─► passive (InternetDB, reverse DNS) ─► naabu top 100 ─► nmap / tlsx / httpx
      ─► names and virtual hosts ─► possible CVEs ─► changes ─► Telegram / Discord
```

**افزودن محدوده (Scope):** از مسیر Targets → company → Network، در هر خط یک مقدار وارد کنید. قالب ورودی می‌تواند `value` یا `label | value` باشد؛ برای نمونه:

```text
office | 198.51.100.0/24
```

ASN فقط ثبت می‌شود؛ روی **Show prefixes** بزنید و فقط Prefixهایی را اضافه کنید که خود برنامه نمایش می‌دهد. بخش **Exclude**، IP، CIDR و نام دامنه می‌پذیرد. حذف دامنه‌ها فقط بر شناسایی شبکه اثر دارد و اسکن دامنه را تغییر نمی‌دهد.

| مرحله | عملکرد |
|---|---|
| Passive | دریافت اطلاعات از Shodan InternetDB و Reverse DNS. در این مرحله درخواستی به میزبان‌های IPv4 ارسال نمی‌شود، اما پرس‌وجوهای DNS انجام می‌شوند. |
| Ports | بررسی ۱۰۰ پورت برتر با `naabu` به‌علاوه پورت‌های شناخته‌شده، در بلوک‌های `/24` و با امکان ادامه اسکن. پورتی که دو بار متوالی شناسایی نشود، بسته در نظر گرفته می‌شود. |
| Services | اجرای `nmap -sV`، `tlsx` و `httpx` فقط روی پورت‌های باز؛ تکرار بررسی هر ۷ روز. |
| Names | بررسی PTR، گواهی‌ها، Redirectها و دامنه‌های شناخته‌شده. نام‌های داخل Scope به اسکن بعدی دامنه اضافه می‌شوند؛ برای نام‌های خارج از Scope درخواست HTTP ارسال نمی‌شود. |
| CVEs | بررسی Shodan CVEDB بر اساس نسخه محصول، همراه با KEV و EPSS. تطبیق نسخه فقط یک سرنخ است و به معنی تأیید آسیب‌پذیری نیست. |
| Priority | اولویت بالا: KEV، پایگاه داده یا صفحه ورود/مدیریت. اولویت متوسط: CVSS برابر یا بیشتر از ۷، دسترسی از راه دور یا اشتراک فایل. سایر موارد در اولویت پایین قرار می‌گیرند. |

**IPv6:** محدوده‌های IPv6 برای اسکن کامل بسیار بزرگ هستند. آدرس‌ها از رکوردهای AAAA و پیمایش درخت Reverse DNS به دست می‌آیند؛ اسکن فعال همچنین ۲۵۶ آدرس ابتدایی هر `/64` شناسایی‌شده را بررسی می‌کند. سرور باید اتصال IPv6 فعال داشته باشد.

**اجرای اسکن:** دکمه **Network scan** کنار Run scan، شبکه‌های تمام شرکت‌ها را بررسی می‌کند. در صفحه هر شرکت دکمه **Start scan** و در صفحه هر میزبان دکمه **Full port scan** وجود دارد. زمان‌بندی را از مسیر **Settings → Network scan schedule** تنظیم کنید: روزانه، هر ۲ یا ۳ روز، هفتگی یا ماهانه؛ محدودیت تعداد بسته در ثانیه نیز قابل تنظیم است.

**جست‌وجو:** می‌توانید بر اساس IP، دامنه، پورت، `priority:high`، `tag:database`، `tag:kev` یا شماره CVE جست‌وجو کنید.

> فقط محدوده‌هایی را اسکن کنید که مجوز بررسی آن‌ها را دارید و پیش از اسکن فعال، قوانین برنامه و محدودیت نرخ درخواست را بررسی کنید.

## ✨ ویژگی‌ها

- نصب‌کننده با یک دستور که ابتدا پیش‌نیازها را بررسی می‌کند و فقط موارد نصب‌نشده را نصب می‌کند؛ شامل بسته‌های سیستم، Python، ابزارهای اسکن و MongoDB.
- اجرا به‌صورت سرویس؛ شروع خودکار هنگام بوت و راه‌اندازی مجدد در صورت توقف، همراه با امکان مشاهده وضعیت از طریق `systemctl`.
- رابط وب سازگار با دسکتاپ، تبلت و موبایل؛ شامل نمای کلی، جدول‌های قابل جست‌وجو و صفحه‌بندی‌شده، تاریخچه تغییرات، اهداف، اعلان‌ها و تنظیمات.
- یک کادر جست‌وجو برای همه موارد؛ مانند `status:403 tech:nginx -title:login size:>10kb bruteforce:true`.
- زمان‌بندی روزانه از طریق رابط وب و امکان تنظیم تعداد Threadها (پیش‌فرض ۱). اگر اسکن دیگری در حال اجرا باشد، اجرای زمان‌بندی‌شده رد می‌شود.
- دکمه‌های **Run scan** و **Stop scan**؛ تا زمانی که پایگاه داده در دسترس نباشد، دامنه‌ای تعریف نشده باشد یا ابزارهای لازم نصب نشده باشند، امکان اجرای اسکن غیرفعال می‌ماند و دلیل آن نمایش داده می‌شود.
- ذخیره اندازه صفحه (`Content-Length`) برای هر زیردامنه فعال. تغییر اندازه صفحه بی‌سروصدا ذخیره می‌شود و به‌عنوان تغییر گزارش نمی‌شود؛ چون اندازه صفحات پویا مرتب تغییر می‌کند.
- ثبت تغییرات وضعیت، عنوان و فناوری‌ها همراه با مقدار قبلی و جدید.
- نگهداری و علامت‌گذاری یافته‌های DNS brute force و امکان فیلتر کردن آن‌ها.
- راهنمای مرحله‌ای اجرای اولیه: کلیدهای API ← اعلان‌ها ← افزودن اولین شرکت.
- دکمه به‌روزرسانی در Settings برای دریافت نسخه جدید از GitHub و راه‌اندازی مجدد Watchtower.
- خروجی CSV از هر فهرست فیلترشده.
- ورود با کد راه‌اندازی یک‌بارمصرف، نشست‌های ۶ ساعته و بازیابی رمز عبور از طریق کد Telegram/Discord یا از سرور.
- ابزار خط فرمان قدیمی (`watchtower ...`) همچنان قابل استفاده است.

## 🖥️ رابط وب

| صفحه | کاربرد |
|---|---|
| Overview | نمایش آمار کلی، جدیدترین زیردامنه‌ها، تغییرات اخیر، وضعیت تنظیم اعلان‌ها و دلیل اجرا نشدن اسکن. |
| Company / domain | سه زبانه Subdomains، New (24h) و Updates؛ جست‌وجو، مرتب‌سازی، صفحه‌بندی، مشاهده جزئیات و خروجی CSV. با کلیک روی URL، سایت باز می‌شود. |
| Network | نمایش میزبان‌ها، پورت‌ها، سرویس‌ها، گواهی‌ها، نام‌ها و CVEهای احتمالی؛ همراه با تاریخچه میزبان و خروجی CSV. |
| Targets | افزودن شرکت همراه دامنه‌ها و شبکه‌ها، حذف یا ویرایش آن‌ها و حذف شرکت. دامنه را می‌توان به شکل URL وارد کرد؛ برای مثال `https://Example.com/path` به `example.com` تبدیل می‌شود. |
| Notifications | تنظیم توکن ربات Telegram و Chat ID یا Discord Webhook. |
| Settings | زمان‌بندی و Threadها، کلیدهای API، مسیر Wordlist و Resolver، بررسی و نصب ابزارها، زمان‌بندی اسکن شبکه، به‌روزرسانی و تغییر رمز عبور. |

نوار بالای صفحه وضعیت اسکن (بیکار، در حال اسکن یا نتیجه آخرین اجرا) را نمایش می‌دهد و دکمه‌های **Run scan** و **Stop scan** را در اختیار می‌گذارد.

فونت‌های Inter و JetBrains Mono از Google Fonts بارگذاری می‌شوند. در نبود اینترنت، فونت‌های پیش‌فرض سیستم جایگزین می‌شوند و رابط همچنان کار می‌کند.

## 🌐 منابع داده

**۱۰ منبع غیرفعال + یک روش فعال**

| # | منبع | نیاز به کلید |
|---|---|---|
| ۱ | [crt.sh](https://crt.sh)؛ شفافیت گواهی‌ها | خیر |
| ۲ | [subfinder](https://github.com/projectdiscovery/subfinder)؛ مجموعه‌ای از منابع | کلید ارائه‌دهنده‌ها اختیاری |
| ۳ | [DNSDumpster](https://dnsdumpster.com) API | بله، کلید DNSDumpster |
| ۴ | [github-subdomains](https://github.com/gwen001/github-subdomains)؛ جست‌وجوی کد | بله، GitHub Token |
| ۵ | [Shodan](https://www.shodan.io) از طریق `shosubgo` | بله، کلید Shodan |
| ۶ | [urlscan.io](https://urlscan.io) | خیر |
| ۷ | [RapidDNS](https://rapiddns.io) | خیر |
| ۸ | [subdomain.center](https://subdomain.center) | خیر |
| ۹ | [Chaos](https://chaos.projectdiscovery.io) از ProjectDiscovery | بله، کلید Chaos |
| ۱۰ | [Wayback Machine](https://web.archive.org)؛ URLهای مشاهده‌شده در گذشته | خیر |
| + | DNS brute force با `puredns` و Wordlist؛ به‌صورت پیش‌فرض ۲۰٬۰۰۰ نام برتر | خیر |

اگر کلید یک منبع خالی باشد، آن منبع همراه با ثبت پیام در Log نادیده گرفته می‌شود. کلیدهای موجود را در **Settings → API keys** وارد کنید.

## 🧰 ابزارها و کتابخانه‌ها

**ابزارهای خارجی** که توسط نصب‌کننده نصب می‌شوند:

| ابزار | کاربرد |
|---|---|
| [subfinder](https://github.com/projectdiscovery/subfinder) | کشف غیرفعال زیردامنه |
| [chaos-client](https://github.com/projectdiscovery/chaos-client) | دریافت داده‌های Chaos |
| [dnsx](https://github.com/projectdiscovery/dnsx) | بررسی و اعتبارسنجی DNS |
| [httpx](https://github.com/projectdiscovery/httpx) | کد وضعیت، عنوان، فناوری‌ها و اندازه صفحه |
| [puredns](https://github.com/d3mondev/puredns) | DNS brute force |
| [massdns](https://github.com/blechschmidt/massdns) | حل سریع و گروهی DNS |
| [shosubgo](https://github.com/incogbyte/shosubgo) | دریافت زیردامنه‌های Shodan |
| [github-subdomains](https://github.com/gwen001/github-subdomains) | زیردامنه‌های یافت‌شده در کدهای GitHub |
| [naabu](https://github.com/projectdiscovery/naabu) | شناسایی پورت شبکه؛ نیازمند `libpcap-dev` |
| [nmap](https://nmap.org) | شناسایی سرویس و نسخه |
| [tlsx](https://github.com/projectdiscovery/tlsx) | بررسی گواهی‌های TLS |
| `curl` | بررسی Virtual Host |

بخش شناسایی شبکه همچنین از سه سرویس رایگان Shodan InternetDB، Shodan CVEDB و RIPEstat استفاده می‌کند. InternetDB برای استفاده غیرتجاری رایگان است؛ شرایط استفاده آن را برای مورد خود بررسی کنید.

**بسته‌های Python:** `requests`، `pymongo`، `PyYAML`، `colorama`، `tldextract` (اسکنر)، `fastapi` و `uvicorn` (رابط وب).

**اجزای دیگر:** MongoDB برای ذخیره‌سازی، cron برای زمان‌بندی، systemd برای سرویس و git برای به‌روزرسانی. رابط وب با HTML، CSS و JavaScript ساده ساخته شده و به مرحله Build یا فریم‌ورک فرانت‌اند نیاز ندارد.

## 📦 نصب

### پیش‌نیازها

- سرور یا ماشین مجازی Linux با Debian 12، Ubuntu 22.04 یا Ubuntu 24.04 (MongoDB 8.0)، یا Ubuntu 20.04 / Debian 11 (MongoDB 7.0). نصب‌کننده از `apt` استفاده می‌کند. در سیستم‌عامل‌های دیگر، پیش‌نیازها را دستی نصب کنید و نصب‌کننده را با گزینه‌های `--skip-system --skip-tools --db-mode existing` اجرا کنید.
- دسترسی Root (`sudo`)، اینترنت و حدود ۲ گیگابایت فضای خالی.
- اگر MongoDB روی همان ماشین نصب می‌شود، پردازنده باید از AVX پشتیبانی کند؛ MongoDB نسخه ۵ به بالا به آن نیاز دارد.
- در Windows یا macOS از ماشین مجازی Linux یا WSL2 استفاده کنید. ابزارهای اسکن و cron فقط روی Linux قابل استفاده‌اند.

### نصب

```bash
git clone https://github.com/MrMohammad81/watchtowerV2.git
cd watchtowerV2
sudo bash install.sh
```

اجرای `bash install.sh` حتی در صورتی که مجوز اجرایی فایل از بین رفته باشد کار می‌کند؛ این اتفاق ممکن است هنگام انتقال مخزن از طریق Windows رخ دهد.

استفاده از `git clone` مهم است؛ دکمه Update برای کار کردن به آن نیاز دارد. اگر ZIP دانلود کرده باشید، نصب‌کننده آدرس GitHub را می‌پرسد و پوشه را به مخزن متصل می‌کند.

نصب‌کننده وضعیت سیستم را بررسی می‌کند و فقط موارد لازم را نصب می‌کند:

| مرحله | بررسی و نصب در صورت نیاز |
|---|---|
| ۱. بسته‌های سیستم | `git`، `curl`، `make`، `gcc`، `python3-venv`، `cron`، `nmap`، `libpcap-dev` و گواهی‌های CA |
| ۲. Python | ساخت محیط مجازی `.venv` و نصب بسته‌های Python |
| ۳. ابزارهای اسکن | ۹ ابزار Go با Toolchain موقت Go و `massdns` که از سورس ساخته می‌شود |
| ۴. Wordlist | فایل `config/wordlist.txt` (۲۰٬۰۰۰ مورد برتر SecLists) و `config/resolver.txt` |
| ۵. پایگاه داده | نصب MongoDB از مخزن رسمی یا اتصال به نمونه موجود؛ ساخت کاربر با رمز قوی، فعال‌سازی احراز هویت و آزمایش اتصال |
| ۶. تنظیمات | تنظیمات پیش‌فرض با یک Thread و فهرست خالی اهداف |
| ۷. شبکه | تشخیص IP سرور، دریافت آدرس و پورت موردنظر، بررسی آزاد بودن پورت، ساخت سرویس systemd و پیشنهاد باز کردن پورت در ufw |
| ۸. اجرا | راه‌اندازی سرویس، انتظار برای پاسخ‌گویی و نمایش آدرس و کد راه‌اندازی |

ممکن است این پرسش‌ها نمایش داده شوند:

- **MongoDB:** نصب روی همین سرور (پیشنهادی) یا اتصال به نمونه موجود. هنگام نصب، نام کاربر و رمز عبور انتخاب می‌شود؛ با Enter یک رمز قوی ساخته و در `data/runtime.json` ذخیره می‌شود.
- **آدرس Listen:** مقدار `0.0.0.0` برای همه آدرس‌ها (پیش‌فرض) یا یک آدرس مشخص.
- **پورت:** پیش‌فرض `8000`؛ اگر اشغال باشد، پورت آزاد بعدی پیشنهاد می‌شود.
- **آدرس GitHub برای به‌روزرسانی:** فقط اگر پوشه، Clone یک مخزن Git نباشد.

در پایان، اطلاعاتی مشابه نمونه زیر نمایش داده می‌شود:

```text
================================================================
  Watchtower is installed and running.

  Open:   http://203.0.113.10:8000/
  Setup code (use it to create your account):   K7QD-4M2X

  Status:   systemctl status watchtower
  Logs:     journalctl -u watchtower -f
  Restart:  sudo systemctl restart watchtower
================================================================
```

> سرویس با کاربری اجرا می‌شود که مالک پوشه پروژه است (اگر با root نصب کرده باشید، با root اجرا می‌شود). ابزارها در `/usr/local/bin` قرار می‌گیرند.

### نصب بدون پرسش تعاملی

```bash
sudo bash install.sh --yes --port 8443 --db-mode local --db-user watchtower --db-password 'a-strong-password'
sudo bash install.sh --yes --db-mode existing --db-uri 'mongodb://user:pass@10.0.0.5:27017/?authSource=admin'
```

| گزینه | توضیح |
|---|---|
| `--yes` | بدون پرسش، از پیش‌فرض‌ها و گزینه‌های زیر استفاده می‌کند |
| `--dry-run` | اقداماتی را که انجام می‌شد نمایش می‌دهد، بدون اعمال تغییر |
| `--host`، `--port` | آدرس و پورت Listen |
| `--db-mode local\|existing`، `--db-uri`، `--db-user`، `--db-password` | تنظیمات پایگاه داده |
| `--repo-url`، `--branch` | آدرس GitHub و شاخه مورد استفاده برای به‌روزرسانی |
| `--tools-only` | فقط بسته‌های سیستم و ابزارهای اسکن نصب‌نشده را نصب می‌کند |
| `--skip-tools`، `--skip-system` | نصب ابزارهای اسکن یا بسته‌های سیستم را رد می‌کند |
| `--uninstall` | سرویس و فرمان `watchtower` را حذف می‌کند؛ داده‌ها و ابزارها باقی می‌مانند |

نصب‌کننده را می‌توان دوباره اجرا کرد؛ مراحل تکمیل‌شده رد می‌شوند. برای تغییر آدرس یا پورت، فایل `data/web.json` را ویرایش و سرویس را با `sudo systemctl restart watchtower` راه‌اندازی مجدد کنید.

## 🚀 اجرای اولیه

1. آدرسی را که نصب‌کننده نمایش داده است باز کنید.
2. کد راه‌اندازی را وارد کنید، نام کاربری و رمز عبور (حداقل ۱۰ کاراکتر) انتخاب کنید. پس از این مرحله صفحه Setup دیگر نمایش داده نمی‌شود.
3. Watchtower شما را یک‌بار از سه مرحله عبور می‌دهد؛ هر کلید یا کانالی را که ندارید می‌توانید رد کنید:
   1. **API keys** در Settings: شامل Shodan، Chaos، GitHub Token و DNSDumpster.
   2. **Notifications:** تنظیم Telegram و/یا Discord.
   3. **Add a company** در Targets: ثبت نام شرکت و دامنه‌های آن.
4. دکمه **Run scan** را بزنید یا زمان‌بندی روزانه را در Settings فعال کنید.

پس از عبور از مراحل ۱ و ۲، امکان افزودن شرکت‌ها فعال می‌شود.

اگر کد راه‌اندازی را گم کردید:

```bash
journalctl -u watchtower | grep "Setup code"
```

## 📘 استفاده از Watchtower

### جست‌وجو

کادر جست‌وجوی بالای هر جدول از این عبارت‌ها پشتیبانی می‌کند:

| عبارت | معنی |
|---|---|
| `admin` | وجود واژه در URL، عنوان، فناوری‌ها یا وضعیت |
| `status:403` / `status:4xx` | کد وضعیت دقیق یا یک گروه کامل از کدها |
| `tech:nginx` | فناوری شامل عبارت موردنظر باشد |
| `title:"admin panel"` | عنوان شامل عبارت باشد؛ برای عبارت‌های چندکلمه‌ای از کوتیشن استفاده کنید |
| `url:api` | آدرس شامل عبارت باشد |
| `size:>10kb`، `size:1k-5k`، `size:<500` | اندازه صفحه با واحدهای `b`، `kb` یا `mb` |
| `bruteforce:true` | نتیجه‌ای که از DNS brute force به دست آمده است |
| `-status:404` | علامت منفی، شرط را معکوس می‌کند |

شرط‌ها با AND ترکیب می‌شوند. مقادیر به‌صورت Literal تطبیق داده می‌شوند، نه Pattern. عبارت جست‌وجو، ترتیب مرتب‌سازی و شماره صفحه در نوار آدرس نگهداری می‌شوند؛ بنابراین می‌توانید یک نما را کپی یا Refresh کنید.

### اسکن‌ها

- **Run scan:** همان برنامه‌ای را اجرا می‌کند که cron اجرا می‌کند. اگر پایگاه داده در دسترس نباشد، دامنه‌ای اضافه نشده باشد یا `httpx`/`dnsx` نصب نباشند، دکمه غیرفعال و دلیل آن نمایش داده می‌شود.
- **Stop scan:** اسکن و ابزارهایی را که اجرا کرده است متوقف می‌کند. دامنه‌هایی که پردازش آن‌ها تمام شده ذخیره می‌شوند؛ دامنه‌های در حال پردازش کنار گذاشته می‌شوند تا در اجرای بعدی دوباره بررسی شوند. زمان‌بندی روزانه فعال باقی می‌ماند.
- **Daily schedule** در Settings: ساعت اجرا بر اساس زمان سرور و تعداد Threadها (۱ تا ۲۰، پیش‌فرض ۱) را انتخاب کنید. Watchtower فقط بلوک مشخص‌شده خود را در crontab کاربر سرویس می‌نویسد و سایر بخش‌ها را تغییر نمی‌دهد. Thread بیشتر می‌تواند اسکن را سریع‌تر کند، اما CPU و پهنای باند بیشتری مصرف می‌کند.
- اگر هنگام اجرای زمان‌بندی، اسکن دیگری در حال اجرا باشد، اجرای جدید رد می‌شود.
- حذف دامنه یا شرکت هنگام اجرای اسکن امکان‌پذیر نیست.

### خواندن نتایج

- **Subdomains:** همه زیردامنه‌های فعال همراه با وضعیت، اندازه، عنوان، فناوری‌ها، زمان اولین مشاهده و آخرین تغییر. نشان بنفش *BruteForce* مواردی را مشخص می‌کند که از DNS brute force به دست آمده‌اند.
- **New (24h):** زیردامنه‌هایی که در ۲۴ ساعت گذشته برای اولین بار مشاهده شده‌اند.
- **Updates:** تغییرات وضعیت، عنوان، فناوری‌ها و پرچم brute force همراه با مقدار قبلی و جدید.

فقط زیردامنه‌هایی ذخیره می‌شوند که به HTTP/HTTPS پاسخ می‌دهند؛ بنابراین آمار تعداد، مربوط به زیردامنه‌های فعال است.

## ⌨️ خط فرمان

نصب‌کننده فرمان `watchtower` را اضافه می‌کند؛ این فرمان `main.py` را از محیط Python پروژه اجرا می‌کند:

```bash
watchtower -u example.com                          # اسکن یک دامنه
watchtower --targets-file data/targets.yml         # اسکن همه اهداف
watchtower --programs                              # نمایش شرکت‌ها
watchtower --domains company1                      # نمایش دامنه‌های یک شرکت
watchtower --show-httpx company1 --status 200 --title admin
watchtower --show-httpx company1 --dns-check true  # فقط یافته‌های DNS brute force
watchtower --show-new company1                     # موارد جدید در ۲۴ ساعت گذشته
watchtower --show-updates company1 --tech nginx
watchtower --drop company1                         # حذف یک شرکت
watchtower --drop company1 --domain-name example.com
watchtower --update                                # به‌روزرسانی از GitHub
```

| گزینه | توضیح |
|---|---|
| `-u`، `--domain` | اسکن یک دامنه |
| `--targets-file`، `--threads` | اسکن فهرست YAML و تعیین تعداد Thread |
| `--programs`، `--domains COMPANY` | نمایش شرکت‌ها یا دامنه‌های شرکت |
| `--show-httpx`، `--show-new`، `--show-updates COMPANY` | جست‌وجو در نتایج ذخیره‌شده |
| `--domain-name` | محدود کردن جست‌وجو یا حذف به یک دامنه |
| `--status`، `--title`، `--tech`، `--url`، `--dns-check` | فیلترهای جست‌وجو |
| `--drop COMPANY` | حذف شرکت یا با `--domain-name` حذف یک دامنه |
| `--update` | به‌روزرسانی Watchtower |

اجرای شناسایی شبکه از خط فرمان (داخل پوشه پروژه):

```bash
.venv/bin/python run_network.py
.venv/bin/python run_network.py --company company1
.venv/bin/python run_network.py --company company1 --passive
.venv/bin/python run_network.py --company company1 --rate 300 --fresh
.venv/bin/python run_network.py --company company1 --full-port 198.51.100.10
```

برای مشاهده وضعیت یا توقف اسکن در حال اجرا، از `python3 run_scan.py --status` یا `--stop` استفاده کنید؛ فرمان را داخل پوشه پروژه و با `.venv/bin/python` اجرا کنید.

## 📢 اعلان‌ها

Watchtower موارد زیر را ارسال می‌کند:

- خلاصه پس از اولین اسکن یک دامنه؛
- هر زیردامنه جدید؛
- تغییرات وضعیت، عنوان و فناوری‌ها؛
- یافته‌های DNS brute force با وضعیت ۲۰۰، ۴۰۳ یا ۴۰۴؛
- فایل CSV در صورتی که پیام از حد مجاز طولانی‌تر شود.

### Telegram

1. در Telegram با **@BotFather** گفتگو کنید، دستور `/newbot` را بفرستید و Bot Token را دریافت کنید.
2. ربات را به گروه یا کانال اضافه کنید (برای کانال باید مدیر باشد) یا یک گفت‌وگوی مستقیم با آن آغاز کنید.
3. برای دریافت **Chat ID**، در همان گفت‌وگو یک پیام بفرستید؛ سپس آدرس `https://api.telegram.org/bot<TOKEN>/getUpdates` را باز کنید و مقدار `"chat":{"id": ...}` را پیدا کنید. شناسه گروه‌ها معمولاً با `-100` شروع می‌شود.
4. هر دو مقدار را در **Notifications → Telegram** وارد کنید.

### Discord

1. در سرور Discord به مسیر Channel settings → Integrations → Webhooks → New webhook بروید.
2. Webhook URL را کپی و در **Notifications → Discord** وارد کنید.

توکن‌ها و Webhookهای ذخیره‌شده دوباره در رابط نمایش داده نمی‌شوند؛ برای جایگزینی، مقدار جدید وارد کنید. مقادیر جدید از اسکن بعدی اعمال می‌شوند.

## 🔄 به‌روزرسانی

از مسیر **Settings → Updates → Check for updates** نسخه جدید را بررسی کنید. اگر نسخه جدیدی در GitHub وجود داشته باشد، فهرست تغییرات و دکمه **Update now** نمایش داده می‌شود. Watchtower نسخه جدید را دریافت می‌کند، تغییرات محلی فایل‌های تحت Git را حفظ می‌کند، در صورت نیاز بسته‌های Python را نصب می‌کند و خودش را راه‌اندازی مجدد می‌کند. پس از بازگشت سرویس، صفحه بارگذاری مجدد می‌شود. هنگام اجرای اسکن، به‌روزرسانی مجاز نیست.

**ابزارهای جدید پس از به‌روزرسانی:** اگر سرویس با root اجرا شود، پس از راه‌اندازی مجدد ابزارهای شبکه نصب‌نشده را نصب می‌کند؛ گزارش در `data/run/tools-install.log` قرار می‌گیرد. همچنین در Settings → External tools دکمه **Install missing tools** وجود دارد. در غیر این صورت، در پوشه پروژه اجرا کنید:

```bash
sudo bash install.sh --tools-only
```

به‌روزرسانی هنگام اجرای اسکن شبکه نیز انجام نمی‌شود.

برای این قابلیت، پوشه باید Clone یک مخزن Git باشد و آدرس GitHub داشته باشد (`git remote -v`). فرمان `watchtower --update` نیز همین کار را از خط فرمان انجام می‌دهد.

## 🔐 امنیت و HTTPS

- به‌جز صفحه‌های ورود، دسترسی به همه بخش‌ها نیازمند نشست معتبر است. نشست‌ها ۶ ساعت اعتبار دارند؛ با تنظیم `WATCHTOWER_SESSION_HOURS` می‌توان این مدت را تغییر داد. پس از پایان نشست، کاربر دوباره وارد سیستم می‌شود و به صفحه قبلی بازمی‌گردد.
- رمزهای عبور به‌صورت Hash با الگوریتم scrypt ذخیره می‌شوند. پس از ۵ ورود ناموفق، آدرس به مدت ۱۰ دقیقه مسدود می‌شود. تغییر رمز عبور همه نشست‌ها را باطل می‌کند.
- Cookieها از `HttpOnly` و `SameSite=Strict` استفاده می‌کنند و در HTTPS دارای `Secure` هستند. درخواست‌های تغییردهنده وضعیت از سایت‌های دیگر رد می‌شوند و صفحات دارای Content Security Policy سخت‌گیرانه هستند.
- کلیدهای API، توکن‌ها و Webhookها در `data/runtime.json` با مجوز فایل 0600 ذخیره می‌شوند و به مرورگر بازگردانده نمی‌شوند.
- عنوان صفحه‌ها از سایت‌های اسکن‌شده می‌آید، اما همیشه به‌صورت متن ساده نمایش داده می‌شود. خروجی CSV سلول‌هایی را که با `=`، `+`، `-` یا `@` شروع می‌شوند خنثی می‌کند.

**بدون HTTPS، رمز عبور و Cookie نشست در شبکه به‌صورت متن قابل‌خواندن منتقل می‌شوند.** اگر پورت را در اینترنت باز می‌کنید، یکی از روش‌های زیر را انتخاب کنید:

1. **HTTPS داخلی** با گواهی Self-signed؛ مرورگر یک‌بار هشدار می‌دهد:

   ```bash
   cd /path/to/watchtower
   openssl req -x509 -newkey rsa:4096 -sha256 -days 825 -nodes \
     -keyout data/tls.key -out data/tls.crt -subj "/CN=watchtower" \
     -addext "subjectAltName=IP:YOUR_SERVER_IP"
   chmod 600 data/tls.key
   ```

   دو مسیر گواهی را به `data/web.json` اضافه کنید و سرویس را راه‌اندازی مجدد کنید:

   ```json
   {"host": "0.0.0.0", "port": 8000,
    "ssl_certfile": "/path/to/watchtower/data/tls.crt",
    "ssl_keyfile": "/path/to/watchtower/data/tls.key"}
   ```

   ```bash
   sudo systemctl restart watchtower
   ```

2. **Reverse Proxy** با گواهی معتبر (Caddy یا nginx) در مقابل `127.0.0.1:PORT`. مقدار `"host": "127.0.0.1"` را در `data/web.json` تنظیم کنید و Header مربوط به `Host` را بدون تغییر نگه دارید.
3. **تونل SSH** بدون انتشار مستقیم سرویس در اینترنت: مقدار `"host": "127.0.0.1"` را تنظیم و از فرمان زیر استفاده کنید:

   ```bash
   ssh -L 8000:127.0.0.1:8000 user@server
   ```

از رمز عبور طولانی و منحصربه‌فرد استفاده کنید؛ محدودیت ورود ناموفق بر اساس آدرس اعمال می‌شود.

## 🗂️ فایل‌ها، داده‌ها و پشتیبان‌گیری

| مسیر | محتوا |
|---|---|
| `data/targets.yml` | شرکت‌ها و دامنه‌ها؛ از صفحه Targets نوشته و توسط اسکن‌ها خوانده می‌شود. تحت Git نیست؛ قالب نمونه در `data/targets.example.yml` قرار دارد. |
| `data/runtime.json` | مقادیر ذخیره‌شده از رابط: آدرس پایگاه داده، کلیدهای API، توکن‌ها و Threadها؛ با مجوز 0600 |
| `data/auth.json` | حساب کاربری، Hash رمز عبور و کلید نشست |
| `data/web.json` | آدرس، پورت و فایل‌های TLS اختیاری انتخاب‌شده هنگام نصب |
| `data/onboarding.json` | وضعیت راهنمای اجرای اولیه |
| `data/run/` | قفل و وضعیت اسکن، فایل‌های `cron.log` و `manual.log` و کد راه‌اندازی تا زمان ایجاد حساب |
| `data/run/network.log`، `network-cron.log` | خروجی اسکن‌های شبکه |
| `data/run/network_schedule.json` | زمان‌بندی و نرخ اسکن شبکه |
| `config/settings.py` | تنظیمات پیش‌فرض؛ مقادیر `runtime.json` بر آن‌ها اولویت دارند |
| `config/wordlist.txt`، `config/resolver.txt` | Wordlist مربوط به brute force و DNS Resolverها |

فایل‌های پوشه `data/` که حاوی اطلاعات محرمانه هستند در `.gitignore` قرار دارند؛ هرگز آن‌ها را Commit نکنید.

**ساختار پایگاه داده:** برای هر شرکت یک پایگاه داده MongoDB با نام `<company>_db` ساخته می‌شود؛ نقطه و خط تیره به `_` تبدیل می‌شوند. برای هر دامنه دو Collection با نام‌های `<domain>_httpx_results` و `<domain>_update_logs` وجود دارد. شناسایی شبکه Collectionهای `net_hosts`، `net_services`، `net_names`، `net_seeds`، `net_changes` و `net_meta` را اضافه می‌کند.

نمونه سند:

```json
{
  "url": "https://admin.example.com",
  "status": "200",
  "title": "Admin Login",
  "tech": ["nginx", "php"],
  "content_length": 4312,
  "bruteforce": true,
  "created_at": "2026-12-19T09:00:00",
  "updated_at": "2026-12-19T09:00:00"
}
```

نمونه رکورد ثبت تغییرات:

```json
{"url": "...", "diff": {"status": {"old": "200", "new": "403"}}, "updated_at": "..."}
```

**پشتیبان‌گیری:** از پوشه `data/` کپی تهیه کنید و از پایگاه داده خروجی بگیرید:

```bash
mongodump --uri "<your MONGO_URI>" --out backup/
```

**فراموشی رمز عبور:** از گزینه *Forgot password* در صفحه ورود استفاده کنید؛ کد بازیابی از طریق Telegram یا Discord ارسال می‌شود. یا روی سرور، با کاربر سرویس اجرا کنید:

```bash
cd /path/to/watchtower && sudo -u SERVICE_USER .venv/bin/python run_web.py --reset-password
```

**حذف نصب:** فرمان `sudo bash install.sh --uninstall` سرویس و فرمان `watchtower` را حذف می‌کند. داده‌ها، MongoDB و ابزارها باقی می‌مانند؛ در صورت نیاز آن‌ها را جداگانه حذف کنید.

## 🩺 عیب‌یابی

| مشکل | راهکار |
|---|---|
| صفحه باز نمی‌شود | `systemctl status watchtower` و `journalctl -u watchtower -n 50` را بررسی کنید. باز بودن پورت در Firewall یا Cloud Security Group و استفاده از `http://` همراه پورت صحیح را بررسی کنید. |
| پیام "Port … is already in use" | برنامه دیگری از آن پورت استفاده می‌کند. مقدار `port` را در `data/web.json` تغییر دهید و سرویس را Restart کنید. |
| دکمه Run scan غیرفعال است | دلیل را با قرار دادن نشانگر روی دکمه ببینید: عدم دسترسی به پایگاه داده، نبود دامنه یا نصب نبودن `httpx`/`dnsx`. وضعیت ابزارها در Settings نمایش داده می‌شود. |
| اسکن هیچ نتیجه‌ای پیدا نمی‌کند | فایل `data/run/manual.log` یا `cron.log` را بررسی کنید. نبود کلید API فقط منبع مربوط به همان کلید را غیرفعال می‌کند. |
| اسکن‌های Cron اجرا نمی‌شوند | خروجی `crontab -l` کاربر سرویس باید بلوک `watchtower-begin` را داشته باشد؛ وضعیت cron را با `systemctl status cron` بررسی کنید. ابزارها باید در `/usr/local/bin` یا مسیر دیگری در `PATH` سرویس نصب شده باشند. |
| اسکن شبکه بلافاصله شکست می‌خورد | `data/run/network.log` را بررسی کنید. ابزارهای نصب‌نشده در Settings → External tools نمایش داده می‌شوند. |
| نتیجه IPv6 وجود ندارد | سرور باید IPv6 فعال داشته باشد (`ip -6 route`). میزبان‌هایی که هیچ رکورد DNS ندارند ممکن است پیدا نشوند. |
| MongoDB شروع نمی‌شود | `journalctl -u mongod -n 30` را بررسی کنید. CPU بدون AVX قادر به اجرای MongoDB 5 به بالا نیست؛ از MongoDB خارجی استفاده کنید. |
| پیام "Cannot reach the database" | وضعیت `mongod` و خط `MONGO_URI` در `data/runtime.json` را بررسی کنید. |
| دکمه Update پیام "not a git clone" می‌دهد | در پوشه `git init` و `git remote add origin <url>` را اجرا کنید یا `sudo bash install.sh` را دوباره اجرا کنید. |
| پیام Telegram دریافت نمی‌شود | ربات باید عضو گفت‌وگو باشد و در گروه اجازه ارسال پیام داشته باشد؛ Chat ID گروه با `-100` شروع می‌شود. |

## 🧱 ساختار پروژه

```text
watchtower/
├── install.sh / install.py     نصب‌کننده
├── main.py                     نقطه ورود خط فرمان (watchtower)
├── run_web.py                  اجرای رابط وب
├── run_scan.py                 اجرا و توقف اسکن دامنه
├── run_network.py              شناسایی شبکه با قفل و زمان‌بندی مستقل
├── network/                    scope، passive، ports، services، names، IPv6، CVE، storage، notify، schedule
├── cli/                        گزینه‌های خط فرمان
├── core/                       اسکنر، منابع زیردامنه، اعلان‌ها و وضعیت اسکن
├── database/                   دسترسی MongoDB
├── helpers/ services/ utils/   قالب‌بندی، ارسال Telegram/Discord و Log
├── config/                     تنظیمات، Resolver و Wordlist
├── web/                        Backend مبتنی بر FastAPI
│   └── static/                 رابط کاربری: index.html، app.css، app.js
├── data/                       داده‌های کاربر
├── docs/                       مستندات تکمیلی
└── tests/                      آزمون‌ها و سرور پیش‌نمایش با داده نمونه
```

## 🧪 آزمون‌ها

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python tests/test_phase1.py      # قفل اسکن، توقف و فایل تنظیمات
.venv/bin/python tests/test_phase2.py      # ورود، جست‌وجو و API
.venv/bin/python tests/test_phase3.py      # اهداف، زمان‌بندی و کنترل اسکن
.venv/bin/python tests/test_features.py    # بررسی آمادگی، راهنمای اولیه و به‌روزرسانی
.venv/bin/python tests/test_installer.py   # منطق نصب‌کننده
.venv/bin/python tests/test_network_scope.py
.venv/bin/python tests/test_network_discovery.py
chmod +x tests/fakes/bin/*                  # ابزارهای جایگزین برای naabu، nmap و ...
.venv/bin/python tests/test_network_e2e.py  # اسکن کامل شبکه با ابزارهای جایگزین
```

برای پیش‌نمایش رابط با داده نمونه، بدون MongoDB یا اسکن، اجرا کنید:

```bash
.venv/bin/python tests/dev_server.py
```

سپس آدرس `http://127.0.0.1:8001` را باز کنید. نام کاربری `demo` و رمز عبور `demo-password-1` است.

فایل `Dockerfile` این مخزن فقط ابزار خط فرمان را می‌سازد و شامل رابط وب یا نصب‌کننده نیست؛ برای نصب کامل سیستم از نصب‌کننده بالا استفاده کنید.

## 👨‍💻 سازنده

ساخته‌شده با ❤️ توسط **MohammadHossein Mohit**

از Watchtower فقط روی دامنه‌ها و شبکه‌هایی استفاده کنید که مالک آن‌ها هستید یا مجوز بررسی آن‌ها را دارید.

---

[![فارسی](https://img.shields.io/badge/Language-%D9%81%D8%A7%D8%B1%D8%B3%DB%8C-green?style=for-the-badge)](README.fa.md) [![English](https://img.shields.io/badge/Language-English-blue?style=for-the-badge)](README.md)

</div>
