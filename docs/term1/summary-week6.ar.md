# ProofHound — ملخص الأسبوع السادس

**التاريخ:** حوالي 27 أكتوبر 2026.

## السياق (من الأسابيع 1–5)

الأدوات الثابتة (SAST) بتلاقي ثغرات مشبوهة لكن بترفع إنذارات كاذبة كتير؛ الـ fuzzing بيثبت الثغرة
الحقيقية بس محتاج harness مكتوب يدوياً. ProofHound بيوصّل الاتنين: SAST بتدي الـ LLM اللي بيكتب
harness، والـ fuzzer بينفّذه في sandbox معزول، والثغرة ما تتبلّغش غير لما الـ crash يتكرر 3 مرات.
السؤال: نموذج محلي صغير بيقدر يلحق قد إيه بموديل API كبير؟

## اللي اتعمل الأسبوع ده

### 1. ترقية الموديل المحلي من 7B لـ 14B
- بدلنا `Qwen2.5-Coder-7B-Instruct` بـ `Qwen2.5-Coder-14B-Instruct` كـ base model.
- التدريب على Kaggle بـ 2× T4 (30 GB VRAM فعال) بدل T4 واحدة.
- QLoRA 4-bit، rank 16، alpha 32، 3 epochs، 2048 tokens context.
- التدريب أخد حوالي 10-14 ساعة لكل epoch.

### 2. تحضير بيانات تدريب v6 نضيفة
- جمعنا 107 harness مؤكّد من runs السابقة (كلها من Claude و Gemini).
- فلترنا أي harness من حالة في الـ benchmark عشان نضمن *no leakage*.
- التدريب على الـ prompts بالشكل اللي الـ pipeline بيستخدمه وقت التشغيل.

### 3. تجربة v6 في السحابة
- سيرفر الموديل على GPU مستأجر من vast.ai (RTX 6000).
- الـ fuzzing بيفضل محلي عشان Docker-in-Docker مش شغال على vast.
- SSH tunnel للـ port 8000 من الـ cloud للجهاز المحلي.

## النتايج

على مجموعة 16 finding:

| Stage | 7B v4 (قديم) | **14B v6 (جديد)** |
|---|---|---|
| Syntax OK | 87% | 100% |
| Loaded | 72% | 100% |
| Reached | 50% | **87%** |
| **Confirmed** | 18% | **31%** |

قفزة في كل المراحل، مع تحسّن مميّز في **"Reached"** (نسبة الـ harness اللي بيوصل للـ sink).

## اللي حصل في الـ pipeline

- السرعة على السحابة: **5.4 tokens/s** في المتوسط.
- التكلفة: حوالي $0.15/ساعة على vast.ai.
- اكتشفنا إن الـ `extra_special_tokens` لازم يتشال من `tokenizer_config.json` قبل الـ serving
  (transformers بيرفضها كـ list).

## اللي بعد كده (الأسبوع 7)

- إعادة النظر في طريقة التقييم: الـ "38% ceiling" على الـ 16-finding جه من السكورنج على
  كل الـ SAST findings، أغلبها false positives (`.split()` مش regex، إلخ).
- نقل التقييم من **"كل الـ SAST findings"** لـ **"ground_truth فقط من case.yaml"** — ثغرة واحدة
  مؤكدة لكل حالة بـ exploit test يثبتها.
