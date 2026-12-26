<div align="center">

# ARTEX v5 — نسخة المراقبة والقياس

**اختبار اختراق ذاتي مع مراقبة التنفيذ، وإزالة تكرار النتائج، وأدلة قياس قابلة لإعادة الإنتاج.**

</div>

> [!IMPORTANT]
> **الإسناد والاستقلالية.** هذا المستودع **مشتق مستقل من مشروع ARTEX** الذي أنشأه [@Autumn-27](https://github.com/Autumn-27). المستودع الأصلي لم يعد متاحاً على رابطه السابق، والاستمرارية المجتمعية موجودة في [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) برخصة AGPL-3.0 أيضاً.
>
> هذا الفرع يصونه [@Toufiqtoufiqbo](https://github.com/Toufiqtoufiqbo)، و**ليس** المشروع الأصلي ولا ينتمي إليه ولا يحظى بتأييده. التفاصيل في [NOTICE.md](NOTICE.md).
>
> النسخة الإنجليزية الكاملة: [README.md](README.md) — أرشيف التوثيق الصيني: [README.zh-CN.md](README.zh-CN.md).

---

## ما يضيفه هذا الفرع

يُكمل هذا المستودع خط تطوير v5 فوق شيفرة ARTEX الأصلية، ويركّز حسب تقارير المراحل الموجودة فيه على جعل تنفيذ الوكلاء قابلاً للتدقيق والقياس:

| المجال | ما أُضيف |
|---|---|
| **مراقبة التنفيذ** | قياس عن بعد اختياري (`ARTEX_TELEMETRY_DIR`)، وأداة `diagnostics`، ونقاط HTTP للقراءة فقط. |
| **إزالة التكرار** | إزالة تكرار النوايا (intents) والنتائج (findings) حتى لا تضخّم حلقات الوكيل المتكررة النتائج. |
| **حزمة القياس** | مجموعات كشف وتخطيط مع oracles وبيانات ومقاييس وأدلة محفوظة تحت `benchmark/`. |
| **مراحل التحقق** | تقارير حقن الأخطاء والاستعادة (2.1)، وتقارير تقوية الملفات والأمان (2.2)، تحت `docs/`. |
| **قابلية الإعادة** | سكربت مختبر مؤقت (`scripts/setup_lab.ps1`) ودليل [QUICKSTART.md](QUICKSTART.md) بأوامر دقيقة. |

## ما هو ARTEX؟

منصة اختبار اختراق ذاتية متعددة الوكلاء تعمل محلياً (self-hosted): المخطِّط (planner) يستكشف الهدف، والعمّال (workers) يشغّلون أدوات حقيقية، وكل نتيجة تبقى مرتبطة بالأصول وحركة HTTP التي تثبتها. الخلفية بلغة Go مع واجهة Next.js مدمجة، وقاعدة بيانات PostgreSQL، ودعم MCP وأدوات مخصصة.

## الحالة

- **خط التطوير:** ARTEX v5 (المراحل IX.1 – IX.2.4).
- **التحقق المُعلن:** مجموعة الكشف offline بنتيجة 7/7 مع TP=4 وFP=0، ومجموعة التخطيط 8/8 دون تضخيم — انظر [`reports/`](reports/) و[`QUICKSTART.md`](QUICKSTART.md).
- **الإصدارات:** لا يوجد إصدار موسوم (tag) على GitHub بعد؛ البناء من المصدر أو عبر `build.sh`.

هذه النتائج مأخوذة من تقارير المستودع نفسه ولم تُعد الجهة الأصلية التحقق منها بشكل مستقل.

## المتطلبات

- **Go 1.26+** (الوحدة تستهدف 1.26.3)
- **PostgreSQL 16+** (دليل المختبر الموثّق يستخدم 18.x)
- **Node.js 20+** عند إعادة بناء الواجهة فقط
- اختياري: نقطة نهاية LLM متوافقة مع Anthropic أو OpenAI ومفتاح API
- يُفضّل Linux أو macOS أو WSL؛ ويندوز مدعوم للمختبر المحلي عبر PowerShell

## البدء السريع (من المصدر)

```bash
git clone https://github.com/Toufiqtoufiqbo/artex-v5-observability.git
cd artex-v5-observability
```

### مختبر ويندوز / PowerShell

أنشئ قاعدة بيانات مؤقتة ودورين، ثم شغّل الخلفية:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/setup_lab.ps1 `
  -DbName artex_lab -MigrationRole artex_lab_mig -RuntimeRole artex_lab_rt `
  -PgPort 55432 -PgUser postgres

$env:ARTEX_PG_DSN = 'postgres://artex_lab_rt@localhost:55432/artex_lab?sslmode=disable'
go run ./cmd/artex -addr :8787 -data ./data
```

افتح <http://localhost:8787>. أضف `-proxy :8788` إذا أردت وكيل تسجيل حركة HTTP أيضاً.

على Linux/macOS: أنشئ القاعدة والدورين يدوياً، طبّق `db/schema.sql` بدور الترحيل، وامنح دور التشغيل صلاحيات DML، ثم استخدم نفس `ARTEX_PG_DSN`.

> فرض النطاق (scope) يعمل بأسلوب الفشل المغلق: المهمة بلا نطاق (أو بنطاق فارغ صراحةً) لا يمكنها إرسال أي حركة الشبكة. **حدّد نطاقاً صريحاً دائماً** قبل تشغيل أي مهمة.

## القياس

```powershell
go run ./cmd/artex benchmark list
go run ./cmd/artex benchmark run -suite artex-v5-offline-baseline -mode offline -out benchmark-artifacts/run-1 -seed 1
go run ./cmd/artex benchmark run -suite artex-v5-planning-v922 -mode offline -out benchmark-artifacts/run-2 -seed 1
```

النتائج المتوقعة للخط الأساسي الموثّق: offline 7/7 (TP=4, FP=0) والتخطيط 8/8 دون تضخيم. تُكتب الأدلة والبيانات الوصفية في `benchmark-artifacts/`.

## التشخيص

```powershell
go run ./cmd/artex diagnostics summary
go run ./cmd/artex diagnostics task <task-id>
go run ./cmd/artex diagnostics metrics
```

وعند تشغيل الـ API تتوفر نقاط قراءة فقط:

```
GET /api/diagnostics/summary
GET /api/diagnostics/run
GET /api/diagnostics/task
GET /api/diagnostics/timeline
GET /api/diagnostics/trend
GET /api/diagnostics/compare
GET /api/diagnostics/tools
```

هذه النقاط مُحددة بالمالك: `task`/`timeline`/`run`/`tools` تعرض أحداث مهامك
فقط، والعروض الكلية (`summary`/`trend`/`compare`) للمسؤولين فقط. راجع
[docs/UPGRADE.md](docs/UPGRADE.md).

القياس عن بعد معطّل ما لم يُضبط `ARTEX_TELEMETRY_DIR`. راجع [docs/CONFIG_AND_PRIVACY.md](docs/CONFIG_AND_PRIVACY.md).

## بناء ملف تنفيذي

```bash
./build.sh --release
```

يبني الواجهة ويدمجها في ملف Go ثم ينتج أرشيفات المنصات في `dist/`.

## Docker

يقوم `docker-compose.yml` ببناء وتشغيل **صورة هذا المستودع** (خدمة `artex`) مع PostgreSQL. تحتوي الصورة على ملف Linux تنفيذي مسبق البناء فقط، لذا ابنِ واحداً أولاً ثم شغّل الحزمة:

```bash
cd web && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
printf 'POSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 16)" > .env
docker compose up -d --build
```

افتح <http://localhost:8787>. يُنشر منفذ API على جميع الواجهات (التطبيق يرتبط بـ `:8787` داخل الحاوية عبر `ARTEX_ALLOW_NONLOOPBACK_BIND=1`) بينما يبقى وكيل حركة المرور على `127.0.0.1:8788`. يتم ربط `./data` و`./skills`؛ تعمل الحاوية كمستخدم غير جذري (uid 10001)، لذا تأكد من أن `./data` قابل للكتابة من قِبله (على Linux: `sudo chown -R 10001 data`).

استخدم `GOARCH=arm64` و`dist/arm64/artex` على أجهزة ARM. لبناء إصدارات متعددة المعماريات راجع `build.sh --release`؛ ملف Dockerfile يستهلك فقط ملفاً تنفيذياً مسبق البناء تحت `dist/<arch>/`.

## بنية المستودع

| المسار | الغرض |
|---|---|
| `cmd/artex/` | نقطة الدخول، وأوامر CLI والقياس والتشخيص |
| `agent/`, `guard/`, `intercept/` | وقت تشغيل الوكيل، وفرض النطاق، واعتراض الأوامر |
| `benchmark/` | مجموعات القياس وoracles والبيانات والمقاييس |
| `server/`, `web/` | الخلفية والواجهة |
| `reports/` | تقارير مراحل v5 وأدلة القياس (مسارات منقّحة) |
| `docs/` | الإعداد والخصوصية والتحقق وتقارير الأمان |
| `scripts/`, `db/` | سكربتات المختبر، ومخطط PostgreSQL |

## قانوني وأمني

- استخدم ARTEX فقط ضد أنظمة تملكها أو لديك **تفويض كتابي** باختبارها.
- حدّد نطاقاً صريحاً لكل مهمة؛ النطاق الفارغ يعني السماح افتراضياً في الشيفرة الحالية.
- لا تسجّل أو تنشر أسراراً أو رموزاً أو ملفات تعريف ارتباط أو بيانات شخصية تعود لجهات أخرى.
- البرنامج مقدَّم **دون ضمان**، برخصة AGPL-3.0.

## الشكر والرخصة

- **المشروع الأصلي:** ARTEX لـ [@Autumn-27](https://github.com/Autumn-27)
- **الاستمرارية المجتمعية:** [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)
- **هذا الفرع:** بإدارة [@Toufiqtoufiqbo](https://github.com/Toufiqtoufiqbo)

الرخصة: **GNU Affero General Public License v3.0** — انظر [LICENSE](LICENSE) و[NOTICE.md](NOTICE.md). تبقى جميع إشعارات حقوق النشر الأصلية سارية. يُستخدم اسم "ARTEX" وصفياً للإشارة إلى أصل البرنامج.
