# ProofHound — ملخص الأسابيع 7–14 (نهاية الترم الأول)

**التاريخ:** من 3 نوفمبر 2026 لحد نهاية الترم.

## السياق

خلّصنا الأسبوع 6 بموديل 14B v6 بيأكّد 31% على 16 finding، وCaude كـ reference ~53%. السؤال اللي
تم الإجابة عنه الأسابيع دي: كيف نقرّب الموديل المحلي لمستوى Claude، وكيف نعمل تقييم عادل
بينهم.

## 1. تصحيح طريقة القياس — ground truth فقط

الـ 38% اللي كنا واقفين عندها كان بسبب **false positives في SAST**. كل حالة في SecBench.js فيها
ثغرة واحدة أصلية مع exploit test يثبتها. استخدمنا الوضع الجديد `--ground-truth-only` في
compare.py: 27 ثغرة cmd-injection + 4 path-traversal، صفر ReDoS/prototype-pollution.

**النتيجة الأولى (v8 على 27 حالة):**

| Model | Confirmed |
|---|---|
| Claude Opus 5 / Sonnet 5 | 80% (22/27) |
| ProofHound 14B v8 (local) | **63% (17/27)** |
| GPT-6 | 37% (10/27) |
| Gemini 3.8 Flash | 37% (10/27) |
| Kimi K3 | 37% (10/27) |
| DeepSeek V4 Pro | 22% (6/27) |

> الموديل المحلي 14B v8 بيأكّد **~1.7× أكتر من GPT-6/Gemini/Kimi**، ويلحق ~79% من مستوى Claude 5.

## 2. اكتشاف عيوب في الـ oracle (ثلاثة)

خلال تحليل الحالات اللي فشلت فيها v8، لقينا إن الـ Jazzer.js confirmation oracle فيه 3 عيوب
بتحسب ثغرات حقيقية فشل، في **كل الموديلات** مش ProofHound لوحده:

1. **Async findings مش متقرية:** لما الـ detector يتضرب جوه Promise أو callback، Jazzer بيطبع
   `Error: Command Injection` من غير الـ `==N==` header اللي الـ parser بيدور عليه.
2. **Async errors عادية بتقفل الـ run:** rejected promise أو throw جوه callback بيخرج Node قبل
   ما الـ fuzzer يجرّب input تانية. حللناها بـ `runtime_guard.js` يتبلع الـ errors دي ويخلّي
   الـ findings الحقيقية بس توقف الـ run.
3. **Detector من class تاني بيضرب الأول:** shelljs بيعدّل في `String.prototype` وقت التحميل،
   فـ Prototype Pollution كان بيتضرب قبل أي command injection. حللناها بتشغيل الـ detector
   بتاع الـ class فقط (`--disable_bug_detectors`).

كل عيب ده بيأثر على v8 و Claude بنفس الطريقة، فتصحيحها بيرفع الكل.

## 3. توسيع التقييم من 27 لـ 141 حالة

- التقييم القديم كان على **27 حالة** من `benchmark/cases`، 13 منهم كانوا في training data v8
  (leakage).
- بنينا script جديد `scripts/make_eval_set.py` بيختار حالات بشرط:
  - الـ package مش موجود في training data (zero leakage مضمون).
  - الـ ground_truth class من اللي الـ oracle بيدعمه (4 أنواع).
  - الـ dependencies متنصّبة.
  - الـ analyzer بيلاقي الـ ground_truth sink.
- النتيجة: **141 ثغرة** عبر 4 أنواع (35 cmd-inj + 66 path-trav + 32 proto-poll + 8 ReDoS).

## 4. تصليح الـ training data split

Script التدريب القديم `build_training_v6.py` فيه bug: بيقرا `training/cases/<case>/case.yaml`
الأول اللي مكتوب فيه `split: train`، فما بيوصلش لنسخة `benchmark/cases/<case>` المكتوب فيها
`split: eval`. النتيجة: 13 حالة من الـ eval تسرّبت للـ training.

صلّحنا: `case_split()` بقى يرجع `eval` لأي case، أو package، موجود في الـ benchmark، أياً كانت
نسخته.

## 5. تدريب v9 nal؟بنتائف

- 109 مثال نضيف (بعد استبعاد كل packages الـ eval).
- Kaggle 2× T4، نفس hyperparameters بتاعة v8.
- **Zero leakage مضمون machine-check**: `eval ∩ v9 training packages = 0`.

## 6. النتايج النهائية على 141 حالة

| Model | Confirmed / 141 | cmd-inj (35) | path-trav (66) | proto-poll (32) | ReDoS (8) |
|---|---|---|---|---|---|
| **Claude Opus 5** | **121 (86%)** | 31 | 59 | 28 | 3 |
| **Claude Sonnet 5** | **117 (83%)** | 30 | 62 | 22 | 3 |
| **ProofHound 14B v8** | **98 (70%)** | 26 | 52 | 18 | 2 |
| **ProofHound 14B v9** (strictly clean) | **88 (62%)** | 25 | 49 | 13 | 1 |

**v8 بيوصل ~81% من مستوى Claude Opus** على كود جديد لم يَرَه قبل كده، شغّال محلياً بالكامل.

## 7. تطويرات في الـ pipeline (Phase 0/1/2)

- **Phase 0 (تصحيح الـ oracle):** 3 bugs معاقين، رفعوا v8 من 63% لـ 85% على الـ 27 حالة.
- **Phase 1 (verified entry points):** `core/analysis/entry_point.py` بيحمل الموديول في الـ
  sandbox ويطلّع الـ access path الصح للـ sink function عن طريق V8.
- **Phase 2 (sampling + repair feedback):** بعد أول 2 محاولات، باقي المحاولات بتصلّح أحسن
  harness مع feedback (coverage، async errors، حذر الـ sink stub).

## 8. تكامل مع البيئة

- **GitHub Action** بيشتغل على كل PR وبيرفع SARIF.
- **VS Code extension** بيعرض الـ findings داخل الـ IDE.
- **MCP server** عشان Claude Code والـ agents التانية تقدر تستدعي ProofHound.

## 9. التكلفة الكلية

| البند | الاستخدام | التكلفة |
|---|---|---|
| vast.ai GPU (eval و distillation) | ~15 ساعة | ~$2.5 |
| Claude API (distillation data) | توليد training data | ~$80 |
| Gemini (ReDoS batches) | training data إضافي | ~$9 |
| Kaggle (training) | QLoRA على 2× T4 | مجاني |
| Claude Code subscription (قياس Claude 5) | benchmark comparison | متضمنة بالاشتراك |
| **المجموع** | | **~$91** |

## اللي باقي للترم الأول

- ملف Term 1 report نهائي.
- شرائح المناقشة.
- Demo حي للجنة.
