# نشر مرصاد ونبض على Cloudflare عبر GitHub

## مهم قبل النشر
هذا المشروع يستخدم Cloudflare Worker + Static Assets + KV + D1.
لذلك لا ترفعه من زر الرفع المباشر للملفات (Direct Upload). رسالة Cloudflare التي ظهرت لك تعني أن هذا المسار لا يشغّل عملية النشر المطلوبة.

## الطريقة المناسبة من المتصفح
1. ارفع محتويات هذا المجلد إلى مستودع GitHub (يجب أن يكون `wrangler.toml` و`_worker.js` في جذر المستودع).
2. في Cloudflare افتح **Workers & Pages** ثم أنشئ Worker جديداً واختر **Connect to Git** / ربط GitHub (قد يختلف اسم الزر قليلاً).
3. اختر المستودع الذي رفعت إليه الملفات.
4. اجعل مجلد المشروع/Root directory هو `/`، وأمر النشر (Deploy command) هو:
   `npx wrangler deploy`
   لا تضع Build output directory لموقع Pages؛ هذا Worker وليس Pages static-only.
5. قبل أول نشر، أنشئ KV namespace باسم `OTP_KV` وأنشئ D1 database باسم `mersad`.
6. انسخ المعرفين الحقيقيين اللذين يعطيهما Cloudflare، ثم استبدل القيمتين التجريبيتين في `wrangler.toml`:
   - `ضع_معرف_KV_هنا`
   - `ضع_معرف_D1_هنا`
   لا يمكن وضع هذه المعرفات داخل ملف جاهز مسبقاً؛ فهي فريدة لحساب Cloudflare الخاص بك.
7. أنشئ جداول قاعدة البيانات بتشغيل محتوى `schema.sql` على قاعدة D1 (من لوحة D1 Console)، أو نفّذ الأمر:
   `npx wrangler d1 execute mersad --remote --file=schema.sql`
8. أضف إعدادات Worker:
   - Secret: `SESSION_SECRET` (قيمة طويلة وعشوائية).
   - Secret: `RESEND_API_KEY` (مطلوب لإرسال رموز تسجيل الدخول بالبريد).
   - Variable: `MAIL_FROM` (عنوان مرسل موثّق لدى Resend).
   - Variable: `ADMIN_EMAILS` (البريد/العناوين المصرح لها بالإدارة).
   - AI binding باسم `AI` من Workers AI إذا أردت تشغيل نبض عبر Workers AI.
   - Secret `TAVILY_API_KEY` اختياري للبحث الخارجي.
9. أعد النشر بعد حفظ التغييرات.

## ملاحظات مهمة
- لا تضع أي API keys أو أسرار داخل `index.html` أو GitHub.
- إذا لم تربط AI binding أو مزود AI متوافقاً، فلن يعمل رد نبض الذكي حتى لو ظهر مربع المحادثة.
- لا تشارك `SESSION_SECRET` أو مفاتيح Resend/Tavily مع أي شخص.
- هذا الأرشيف لا يحتوي على معرّفات KV/D1 أو مفاتيح حسابك؛ يجب إدخالها في إعداداتك أنت.
- لم يتم تنفيذ نشر فعلي على حساب Cloudflare الخاص بك؛ نجاح النشر النهائي يعتمد على إكمال الربط والإعدادات أعلاه.
