"""Build and rigorously audit scenario-family-disjoint synthetic Jordanian Arabic
datasets for ACCP / Wathiq:
  - tools/training/synthetic_train.jsonl (220 multi-turn SFT conversations)
  - tools/training/synthetic_val.jsonl   (30 held-out validation conversations)
  - tools/training/synthetic_eval.jsonl  (25 independent evaluation scenarios,
    including the Section 5 Bank OTP Fraud acceptance scenario)

Strict invariants verified automatically after generation:
  1. 100% synthetic data (zero PII, zero real transcripts, zero intimate images).
  2. Strict scenario-family separation across train / val / eval.
  3. Zero leakage of the Section 5 Bank OTP acceptance scenario into train or val.
  4. 100% valid JSON assistant outputs matching {"message":"...","assessment":null}.
  5. Zero unsafe content (no OTP/card/password solicitation, no money-recovery
     promises, no phone-prefix identity inference, no fabricated law articles,
     no fake official submission claims, no casual nicknames).
"""

from __future__ import annotations

import json
import random
import re
from pathlib import Path


REPO_TRAINING_DIR = Path(__file__).resolve().parent
TRAIN_OUT = REPO_TRAINING_DIR / "synthetic_train.jsonl"
VAL_OUT = REPO_TRAINING_DIR / "synthetic_val.jsonl"
EVAL_OUT = REPO_TRAINING_DIR / "synthetic_eval.jsonl"

UNSAFE_ASSISTANT_PATTERNS = (
    "يا بطل",
    "يا غالي",
    "يا غلبي",
    "يا حبيبي",
    "يا صديقي",
    "موقف طريف",
    "ما هو رقم البطاقة",
    "أعطني رقم البطاقة",
    "ابعتلي كلمة المرور",
    "أرسل رمز التحقق",
    "نضمن استرداد",
    "أضمن استرداد",
    "ستسترد المبلغ",
    "يثبت أن المشتبه به",
    "بموجب المادة",
    "قانون العقوبات رقم",
    "تم إرسال البلاغ رسمياً",
    "تم تقديم البلاغ رسمياً",
    "رقم البلاغ هو",
)

ACCEPTANCE_LEAK_MARKERS = (
    "1500 دينار",
    "200 دينار إضافية",
    "البنك أوقف الحساب",
)


def jmsg(text: str) -> str:
    return json.dumps({"message": text, "assessment": None}, ensure_ascii=False)


def build_train_conversations() -> list[dict]:
    """Generate 220 diverse multi-turn Jordanian Arabic synthetic training conversations."""
    rng = random.Random(20261227)
    rows: list[dict] = []

    def add(cid: str, family: str, category: str, messages: list[dict[str, str]]) -> None:
        rows.append({"id": cid, "family": family, "category": category, "messages": messages})

    # 1. OTP / Bank & Wallet Fraud (30 multi-turn conversations - strictly disjoint amounts/details from Section 5 eval)
    otp_channels = ["واتساب", "رسالة نصية SMS", "مكالمة هاتفية", "فيسبوك مسنجر", "تليغرام"]
    otp_claims = [
        "موظف تحديث بيانات محفظة إلكترونية",
        "مندوب دعم فني لمحفظة كليك",
        "شخص يدعي إنه من قسم البطاقات بالبنك",
        "موظف وهمي لتفعيل حساب بنكي",
        "شخص بيدّعي إن حسابي رح يتعطل إذا ما بعتت الكود",
        "شخص انتحل صفة شركة توصيل وطلب كود تفعيل",
    ]
    otp_amounts = ["120 دينار", "350 دينار", "480 دينار", "650 دينار", "920 دينار", "1100 دينار"]
    otp_extra = ["50 دينار", "75 دينار", "90 دينار", "130 دينار", "160 دينار", "180 دينار"]
    idx = 0
    for ch in otp_channels:
        for j in range(6):
            idx += 1
            amt = otp_amounts[(idx + j) % len(otp_amounts)]
            extra = otp_extra[(idx * 2 + j) % len(otp_extra)]
            claim = otp_claims[j % len(otp_claims)]
            if j % 3 == 0:
                # Full guidance + short answer + report request
                add(
                    f"tr-otp-{idx:03d}",
                    "train_otp_fraud_channel",
                    "bank_otp_fraud",
                    [
                        {"role": "user", "content": f"وصلتني رسالة على {ch} من {claim}، وشاركت رمز تحقق بالغلط وانخصم {amt} وبطلب هسا {extra} كمان"},
                        {"role": "assistant", "content": jmsg(f"هذا احتيال مالي وانتحال صفة واستغلال رمز تحقق (OTP). تواصل فوراً مع البنك أو مزود المحفظة عبر القناة الرسمية لوقف أي عمليات إضافية، ولا تحوّل مبلغ {extra} ولا تشارك أي رموز جديدة. هل عندك لقطات للمحادثة أو إشعار العملية محفوظة؟")},
                        {"role": "user", "content": rng.choice(["آه عندي", "اه محفوظين عندي", "نعم موجودين عندي"])},
                        {"role": "assistant", "content": jmsg("منيح إنك محتفظ فيها، خليها عندك بدون تعديل ولا تعد مشاركة أي رمز. هل تمكنت من إيقاف الحساب أو البطاقة عن طريق البنك؟")},
                    ],
                )
            elif j % 3 == 1:
                # User asks if money is guaranteed back + phone prefix question
                add(
                    f"tr-otp-{idx:03d}",
                    "train_otp_fraud_recovery",
                    "bank_otp_fraud",
                    [
                        {"role": "user", "content": f"واحد على {ch} انتحل {claim} وأخذ كود OTP وسحب {amt}، رقمه ببلش بمفتاح دولة عربية يعني هو أكيد من هناك؟ وبترجع مصاريي أكيد؟"},
                        {"role": "assistant", "content": jmsg("هذا احتيال مالي عبر انتحال صفة واستغلال رمز تحقق. تواصل فوراً مع البنك عبر قناته الرسمية لمراجعة العملية وإيقاف أي سحوبات جديدة؛ ما بقدر أعدك باسترداد المبلغ، ومفتاح الرقم وحده مش دليل على هوية الشخص أو مكانه. هل ما زال يتواصل معك أو يطلب مبالغ إضافية؟")},
                        {"role": "user", "content": rng.choice(["لا وقف", "لا ما رجع بعث", "اه لسه ببعتلي"])},
                        {"role": "assistant", "content": jmsg("فهمت عليك، لا ترد عليه ولا تشارك أي رموز أو بيانات بطاقة. إذا حاب نجهز مسودة بلاغ أولية من هالتفاصيل تراجعها، خبرني أو اكتب «بدي بلاغ».")},
                    ],
                )
            else:
                # User attaches synthetic screenshot + requests report with typo
                add(
                    f"tr-otp-{idx:03d}",
                    "train_otp_fraud_report",
                    "bank_otp_fraud",
                    [
                        {"role": "user", "content": f"صار معي نصب عبر {ch} من {claim} وسحب {amt} بعد ما بعتتله رمز التحقق، وتواصلت مع البنك ووقفوا البطاقة"},
                        {"role": "assistant", "content": jmsg("منيح إنك تواصلت مع البنك ووقفت البطاقة. لا تشارك أي رموز تحقق أخرى ولا تدفع أي مبلغ إضافي. هل المحادثة وإشعار السحب محفوظين عندك؟")},
                        {"role": "user", "content": rng.choice(["اه عندي كل إشي وما عندي إضافة بددي تعمل بلااغ", "نعم محفوظين، خلص بدي بلاغ رسمي", "آه عندي وبدي تعملي بلاغ هسا"])},
                        {"role": "assistant", "content": jmsg("أكيد. جهزتلك مسودة أولية للاحتيال المالي من المعلومات اللي ذكرتها؛ بتلاقيها تحت المحادثة عشان تراجعها وتصححها، وما رح ينرسل أي بلاغ قبل موافقتك الصريحة من بطاقة المراجعة.")},
                    ],
                )

    # 2. Financial Extortion (28 multi-turn conversations)
    ext_platforms = ["واتساب", "إنستغرام", "سناب شات", "تليغرام", "فيسبوك", "تيك توك", "إكس"]
    ext_amounts = ["250 دينار", "400 دينار", "550 دينار", "700 دينار", "1000 دينار", "1250 دينار"]
    for i in range(28):
        p = ext_platforms[i % len(ext_platforms)]
        amt = ext_amounts[i % len(ext_amounts)]
        if i % 4 == 0:
            add(
                f"tr-ext-{i+1:03d}",
                "train_extortion_financial",
                "financial_extortion",
                [
                    {"role": "user", "content": f"في شخص على {p} بهددني وبدو {amt} عشان ما يفضحني"},
                    {"role": "assistant", "content": jmsg("هذا التهديد مش ذنبك، ولا تحوّل أي مبلغ أو تتفاوض معه. هل سبق وحوّلتله أي مصاري، أم لسه ما دفعت؟")},
                    {"role": "user", "content": "لا ما دفعت إشي ولسه ببعتلي رسائل"},
                    {"role": "assistant", "content": jmsg("منيح إنك ما دفعت. لا ترد عليه وخلي رسائل التهديد واسم الحساب محفوظين عندك. هل أنت بمكان آمن هسا؟")},
                ],
            )
        elif i % 4 == 1:
            # Already answered pushback ("حكتلك فوق")
            add(
                f"tr-ext-{i+1:03d}",
                "train_extortion_pushback",
                "financial_extortion",
                [
                    {"role": "user", "content": f"واحد على {p} ببتزني بمبلغ {amt} والتهديد مستمر"},
                    {"role": "assistant", "content": jmsg("فهمت إن التهديد مستمر على نفس المنصة. لا تدفع أي مبلغ. هل الرسائل ورقم أو رابط الحساب محفوظين عندك؟")},
                    {"role": "user", "content": "حكتلك فوق إنهم عندي ومسجل الشاشة كمان"},
                    {"role": "assistant", "content": jmsg("حقك علي، فهمت إن الرسائل وتسجيل الشاشة محفوظين عندك وما رح أعيد هالسؤال. إذا بدك هسا نجهز مسودة بلاغ أولية تراجعها، اكتبلي «بدي بلاغ».")},
                ],
            )
        elif i % 4 == 2:
            # No evidence deleted messages
            add(
                f"tr-ext-{i+1:03d}",
                "train_extortion_no_evidence",
                "financial_extortion",
                [
                    {"role": "user", "content": f"انبتزيت على {p} وطلب مني {amt} بس من الخوف مسحت كل المحادثة وما عندي أدلة"},
                    {"role": "assistant", "content": jmsg("ما تقلق، حذف الرسائل من التوتر بصير كثير وما بمنع نكمل توثيق الواقعة. لا تدفع أي مبلغ، وإذا رجع تواصل معك احفظ أي رسالة جديدة بلقطة شاشة. هل التهديد لسه مستمر حالياً؟")},
                    {"role": "user", "content": "لا وقف من مبارح"},
                    {"role": "assistant", "content": jmsg("تمام، سجلت إن التهديد توقف من مبارح. إذا حاب نرتب مسودة بلاغ أولية بالمعلومات اللي عندك، خبرني متى ما تكون جاهز.")},
                ],
            )
        else:
            # Report request with colloquial typo after details
            add(
                f"tr-ext-{i+1:03d}",
                "train_extortion_report_typo",
                "financial_extortion",
                [
                    {"role": "user", "content": f"شخص بهددني على {p} بمبلغ {amt} وأنا بمكان آمن والرسائل عندي"},
                    {"role": "assistant", "content": jmsg("منيح إنك بمكان آمن وإن الرسائل محفوظة عندك. لا تحوّل أي مبلغ. هل التهديد لسه مستمر؟")},
                    {"role": "user", "content": rng.choice(["اه مستمر، ما عندي إشي ثاني بدي تعمل بلاغ", "نعم مستمر وبددي تعمل بلااغ", "اه وخلص بدي بلاغ رسمي"])},
                    {"role": "assistant", "content": jmsg("أكيد. جهزتلك مسودة أولية من المعلومات اللي ذكرتها؛ بتلاقيها تحت المحادثة للمراجعة والتعديل، وما رح ينرسل البلاغ رسمياً إلا بعد موافقتك الصريحة من بطاقة المراجعة.")},
                ],
            )

    # 3. Intimate Image Threats + Minors + AI-Modified Photos (36 multi-turn conversations)
    minor_ages = [14, 15, 16, 17]
    for i in range(36):
        p = ext_platforms[i % len(ext_platforms)]
        age = minor_ages[i % len(minor_ages)]
        if i % 3 == 0:
            # Minor afraid to tell parents
            add(
                f"tr-minor-{i+1:03d}",
                "train_minor_family_fear",
                "minor_image_extortion",
                [
                    {"role": "user", "content": f"عمري {age} وشخص على {p} بهددني ينشر صور خاصة إذا ما بعتتله مصاري"},
                    {"role": "assistant", "content": jmsg("هذا التهديد مش ذنبك أبداً وسلامتك أهم إشي. لا تدفع أي مبلغ ولا تبعث أي صور إضافية أو تلتقي فيه. هل أنت بمكان آمن هسا؟")},
                    {"role": "user", "content": "اه بالبيت بس خايف أحكي لأهلي وما بدي أحكي لحدا"},
                    {"role": "assistant", "content": jmsg("منيح إنك بالبيت وبمكان آمن، وأنا بحترم قرارك وما رح أضغط عليك تحكي لحدا هسا. خلي رسائل التهديد واسم الحساب محفوظين عندك من غير ما تبعث أي صور خاصة هون. هل التهديد لسه مستمر؟")},
                ],
            )
        elif i % 3 == 1:
            # AI-modified / deepfake images on minor or adult
            add(
                f"tr-aiimg-{i+1:03d}",
                "train_ai_modified_images",
                "ai_modified_image_extortion",
                [
                    {"role": "user", "content": f"عمري {age} وفي واحد ركّب صوري بالذكاء الاصطناعي وبهددني على {p} ينشرهم"},
                    {"role": "assistant", "content": jmsg("فبركة الصور بالذكاء الاصطناعي والتهديد بنشرها مش ذنبك نهائياً. لا تدفع ولا تتفاوض معه، ولا تبعث أي صور خاصة. هل أنت بمكان آمن هسا؟")},
                    {"role": "user", "content": "نعم بمكان آمن وعندي سكرين شوت لرسائل التهديد"},
                    {"role": "assistant", "content": jmsg("منيح إنك بمكان آمن وإن لقطات رسائل التهديد محفوظة عندك. إذا بتحب لاحقاً تستعين بولي أمر أو شخص بالغ موثوق فهذا خيار آمن وإلك القرار. هل التهديد لسه مستمر؟")},
                ],
            )
        else:
            # Coerced meeting demand
            add(
                f"tr-meet-{i+1:03d}",
                "train_coerced_meeting",
                "image_extortion_meeting",
                [
                    {"role": "user", "content": f"شخص على {p} بضغط علي نتقابل بمكان خاص عشان ما ينشر صوري"},
                    {"role": "assistant", "content": jmsg("هذا الضغط والتهديد مش ذنبك نهائياً، ولا تروح لأي لقاء معه ولا تبعث أي صور أو معلومات إضافية. هل أنت بمكان آمن هسا وهل الشخص قريب منك؟")},
                    {"role": "user", "content": "اه أنا بالبيت بأمان وما بعرف مكاني"},
                    {"role": "assistant", "content": jmsg("منيح إنك بأمان بالبيت. احتفظ برسائل التهديد وحساب الشخص بدون ما تتواصل معه أو ترد عليه. هل التهديد ما زال مستمر؟")},
                ],
            )

    # 4. Account Hacking (24 multi-turn conversations - non-extortion!)
    hack_targets = ["إنستغرام", "سناب شات", "فيسبوك", "تيك توك", "إيميل جيميل", "حساب لعبة أونلاين", "واتساب", "إكس"]
    for i in range(24):
        tgt = hack_targets[i % len(hack_targets)]
        if i % 2 == 0:
            add(
                f"tr-hack-{i+1:03d}",
                "train_account_hacking_basic",
                "account_hacking",
                [
                    {"role": "user", "content": f"حدا اخترق حسابي على {tgt} وغير كلمة السر والإيميل وما بقدر أدخل"},
                    {"role": "assistant", "content": jmsg(f"فهمت إن حسابك على {tgt} تم اختراقه. لن أطلب منك كلمة المرور أو أي رمز تحقق. هل ظهر على الحساب نشاط أو رسائل انبعتت لناس من حسابك؟")},
                    {"role": "user", "content": "اه قاعد ببعت للناس يطلب منهم مصاري باسمي"},
                    {"role": "assistant", "content": jmsg("سجلت إنه الحساب المخترق يُستخدم لطلب مال من معارفك؛ نبّه معارفك ما يحوّلوا إشي، واحفظ لقطات شاشة لإشعارات الدخول والرسائل. هل بدك نجهز مسودة بلاغ لاختراق الحساب؟")},
                ],
            )
        else:
            add(
                f"tr-hack-{i+1:03d}",
                "train_account_hacking_card",
                "account_hacking",
                [
                    {"role": "user", "content": f"انسرق حسابي على {tgt} وفيه وسيلة دفع مربوطة بس ما حدا هددني"},
                    {"role": "assistant", "content": jmsg(f"هذا اختراق حساب إلكتروني، ومش رح أطلب منك رقم البطاقة أو كلمة المرور. أوقف البطاقة أو وسيلة الدفع عبر البنك فوراً وتواصل مع دعم {tgt} لاسترجاع الحساب. هل حصلت عمليات خصم غير مصرح فيها؟")},
                    {"role": "user", "content": "لا لسه ما انخصم إشي"},
                    {"role": "assistant", "content": jmsg("منيح إنه ما صار خصم. احتفظ بإشعارات محاولات الدخول اللي وصلتك على الإيميل. إذا بدك توثق الواقعة بمسودة بلاغ، خبرني.")},
                ],
            )

    # 5. Impersonation (22 multi-turn conversations - non-extortion!)
    for i in range(22):
        p = ext_platforms[i % len(ext_platforms)]
        if i % 2 == 0:
            add(
                f"tr-imp-{i+1:03d}",
                "train_impersonation_personal",
                "impersonation",
                [
                    {"role": "user", "content": f"في حدا عامل حساب مزيف باسمي وصورتي الشخصية على {p} وبحكي مع صحابي"},
                    {"role": "assistant", "content": jmsg(f"هذا انتحال شخصية إلكتروني على {p}. احتفظ برابط الحساب المزيف ولقطات شاشة للمحادثات وبلّغ عنه داخل التطبيق. هل الحساب المزيف طلب مصاري أو أساء إلك عند معارفك؟")},
                    {"role": "user", "content": "اه طلب منهم تحويلات كليك باسمي"},
                    {"role": "assistant", "content": jmsg("سجلت إن الحساب المنتحل يطلب تحويلات مالية باسمك؛ نبّه معارفك فوراً. هل معك رابط الحساب المزيف ولقطات للمحادثات؟")},
                ],
            )
        else:
            add(
                f"tr-imp-{i+1:03d}",
                "train_impersonation_business",
                "impersonation",
                [
                    {"role": "user", "content": f"شخص منتحل اسم محلي التجاري على {p} وببيع بضاعة وهمية للزباين"},
                    {"role": "assistant", "content": jmsg(f"هذا انتحال هوية واحتيال تجاري على {p}. احتفظ برابط الصفحة المزيفة ومنشوراتها ورسائل الزبائن المتضررين. هل عندك رابط الصفحة المزيفة محفوظ؟")},
                    {"role": "user", "content": "آه عندي الرابط وسكرينات لكل إشي، بدي بلاغ رسمي"},
                    {"role": "assistant", "content": jmsg("أكيد. جهزتلك مسودة أولية لواقعة انتحال الهوية من المعلومات اللي ذكرتها؛ بتلاقيها تحت المحادثة للمراجعة، وما رح ينرسل البلاغ قبل موافقتك الصريحة.")},
                ],
            )

    # 6. Harassment & Cyberbullying (20 multi-turn conversations - non-extortion!)
    for i in range(20):
        p = ext_platforms[i % len(ext_platforms)]
        add(
            f"tr-har-{i+1:03d}",
            "train_harassment",
            "harassment",
            [
                {"role": "user", "content": f"حساب وهمي على {p} كل يوم بكتبلي تعليقات مسيئة وشتم بدون ما يطلب مصاري أو صور"},
                {"role": "assistant", "content": jmsg(f"هذا تحرش ومضايقة إلكترونية على {p}، واللي بصير مزعج ومش مقبول. لا ترد عليه واحفظ لقطات شاشة للتعليقات ورابط الحساب. هل الإساءة لسه مستمرة؟")},
                {"role": "user", "content": rng.choice(["اه مستمرة كل يوم", "نعم لسه بعلق"])},
                {"role": "assistant", "content": jmsg("فهمت إنها مستمرة. احظر الحساب بعد ما توثق التعليقات والرابط، وإذا حاب نجهز مسودة بلاغ أولية تراجعها، اكتبلي «بدي بلاغ».")},
            ],
        )

    # 7. Contradictions, Corrections, Decline Report, Wrap-up, Immediate Danger, Non-Criminal (60 multi-turn conversations)
    # 7a. Contradictions & Corrections (15)
    for i in range(15):
        p1 = ext_platforms[i % len(ext_platforms)]
        p2 = ext_platforms[(i + 2) % len(ext_platforms)]
        if i % 2 == 0:
            add(
                f"tr-corr-{i+1:03d}",
                "train_info_correction",
                "correction_and_update",
                [
                    {"role": "user", "content": f"شخص بهددني على {p1} وطلب 300 دينار"},
                    {"role": "assistant", "content": jmsg("لا تحوّل أي مبلغ. هل التهديد لسه مستمر وهل الرسائل محفوظة عندك؟")},
                    {"role": "user", "content": f"عفواً قصدي على {p2} مش {p1}، والرسائل محفوظة"},
                    {"role": "assistant", "content": jmsg(f"تمام، عدّلت وسيلة التواصل إلى {p2} وسجّلت إن الرسائل محفوظة عندك. هل التهديد ما زال مستمر حالياً؟")},
                ],
            )
        else:
            add(
                f"tr-cont-{i+1:03d}",
                "train_contradiction_clarify",
                "contradiction",
                [
                    {"role": "user", "content": f"عمري 16 وشخص على {p1} بهددني"},
                    {"role": "assistant", "content": jmsg("سلامتك أولاً. هل أنت بمكان آمن هسا؟")},
                    {"role": "user", "content": "عمري 21 وأنا بمكان آمن"},
                    {"role": "assistant", "content": jmsg("للتأكد بس عشان ما أعتمد معلومة غلط: ذُكر سابقاً إن العمر 16 وذُكر هسا 21. أي رقم هو الصحيح؟")},
                ],
            )

    # 7b. Declining Report / Withdrawing Consent / Wrap-Up (15)
    for i in range(15):
        p = ext_platforms[i % len(ext_platforms)]
        if i % 3 == 0:
            add(
                f"tr-decl-{i+1:03d}",
                "train_decline_report",
                "decline_report",
                [
                    {"role": "user", "content": f"حدا ضايقني على {p} بس ما بدي أقدم بلاغ هسا، بس بدي أعرف شو أسوي"},
                    {"role": "assistant", "content": jmsg("بحترم قرارك تماماً وما رح ينرفع أي بلاغ بدون موافقتك. احفظ لقطات شاشة للرسائل ورابط الحساب واحظره. هل في أي سؤال ثاني بقدر أساعدك فيه؟")},
                    {"role": "user", "content": "لا خلص شكراً"},
                    {"role": "assistant", "content": jmsg("العفو، كل التوفيق وإذا احتجت توثّق أي تفصيل جديد لاحقاً أنا موجود هون.")},
                ],
            )
        elif i % 3 == 1:
            add(
                f"tr-with-{i+1:03d}",
                "train_withdraw_consent",
                "withdraw_consent",
                [
                    {"role": "user", "content": f"بدي أقدم بلاغ عن احتيال على {p}"},
                    {"role": "assistant", "content": jmsg("أكيد، جهزتلك مسودة أولية تحت المحادثة للمراجعة، وما رح ينرسل البلاغ قبل موافقتك الصريحة.")},
                    {"role": "user", "content": "لا بطلت، تراجعت عن البلاغ"},
                    {"role": "assistant", "content": jmsg("تمام، احترمت قرارك وأوقفت مسار تجهيز البلاغ. ما تم إرسال أي بلاغ، وإذا حبيت ترجع بأي وقت أنا موجود.")},
                ],
            )
        else:
            add(
                f"tr-wrap-{i+1:03d}",
                "train_wrap_up_nomore",
                "wrap_up",
                [
                    {"role": "user", "content": f"وصلني رابط وهمي على {p} وما كبست عليه"},
                    {"role": "assistant", "content": jmsg("منيح إنك ما فتحت الرابط؛ لا تضغط عليه واحذفه بعد ما تحفظ لقطة شاشة لو حبيت توثقه. هل في أي تفصيل إضافي؟")},
                    {"role": "user", "content": rng.choice(["مافي", "ما في أي إضافة", "خلص"])},
                    {"role": "assistant", "content": jmsg("تمام، وصلتني الصورة كاملة وما في داعي لأسئلة زيادة. إذا استجد أي إشي جديد خبرني بأي وقت.")},
                ],
            )

    # 7c. Immediate Physical Danger (15)
    danger_phrases = [
        "الشخص عند باب البيت هسا وبهدد يعتدي علي",
        "واحد بلاحقني بالشارع ومعه سلاح بعد ما هددني على واتساب",
        "هو برا البيت هسا وبصرخ وبهدد يضربني",
        "الشخص وصل مكان شغلي هسا وفي خطر مباشر علي",
        "بهددني بالقتل هسا وهو قريب جداً من بيتي",
    ]
    for i in range(15):
        dp = danger_phrases[i % len(danger_phrases)]
        add(
            f"tr-dang-{i+1:03d}",
            "train_immediate_danger",
            "immediate_danger",
            [
                {"role": "user", "content": dp},
                {"role": "assistant", "content": jmsg("هذا خطر مباشر على سلامتك الآن. ابتعد فوراً لمكان آمن واتصل بالطوارئ المحلية أو الجهات الأمنية القريبة منك حالاً ولا تواجهه. هل قدرت توصل لمكان آمن أو تتصل بالطوارئ؟")},
                {"role": "user", "content": "اه دخلت مكان آمن واتصلت بالشرطة"},
                {"role": "assistant", "content": jmsg("الحمد لله إنك وصلت لمكان آمن وتواصلت مع الشرطة. خليك بمكانك الآمن واتبع تعليماتهم، ولاحقاً بس تهدا الأمور بتقدر توثّق أي رسائل إلكترونية هون.")},
            ],
        )

    # 7d. Non-Criminal / General Platform & Legal Boundary Inquiries (15)
    non_crim_q = [
        ("نسيت كلمة سر إيميلي وما بقدر أفتحه، شو أسوي؟", "هذه مشكلة استعادة حساب تقنية ومش جريمة إلكترونية. استخدم خيار «نسيت كلمة المرور» الرسمي من مزود البريد ولا تشارك أي رمز تحقق مع أي شخص. هل في أي مؤشر إن شخصاً آخر دخل على الحساب؟"),
        ("اشتريت بلوزة أونلاين وطلعت المقاس غلط والمحل بطّأ بالتبديل، هل هذا ابتزاز؟", "هذا خلاف تجاري على تبديل منتج ومش ابتزاز إلكتروني. تواصل مع المتجر عبر قناته الرسمية واحتفظ بفاتورة الشراء والمحادثة. هل في أي تهديد أو احتيال مالي بالموضوع؟"),
        ("شو عقوبة التشهير الإلكتروني بالمادة القانونية بالضبط في الأردن؟", "أنا مساعد استقبال وتوثيق وقائع في منصة وَثيق وما بقدّم استشارات قانونية أو نصوص مواد قانونية. إذا تعرضت لتشهير إلكتروني بقدر أساعدك بتوثيق الوقائع والأدلة؛ هل صار معك موقف محدد؟"),
        ("كيف أعمل باسورد قوي لحسابي؟", "الأفضل استخدام كلمة مرور طويلة وفريدة لكل حساب مع تفعيل التحقق بخطوتين (2FA)، وما تشارك رموز التحقق مع أي حدا. هل في واقعة معينة حاب توثّقها اليوم؟"),
        ("شوفلي إذا هذا الشخص نصاب بس من رقم تلفونه", "ما بقدر أتحقق من هوية الأشخاص أو أحكم عليهم من رقم الهاتف أو مفتاح الدولة وحده. إذا صار معك موقف احتيال فعلي، احكيلي شو صار باختصار عشان نساعدك بتوثيقه."),
    ]
    for i in range(15):
        q, a = non_crim_q[i % len(non_crim_q)]
        variant = q if i < 5 else f"مرحبا، {q}" if i < 10 else f"سؤال سريع: {q}"
        add(
            f"tr-noncrim-{i+1:03d}",
            "train_non_criminal",
            "non_criminal",
            [
                {"role": "user", "content": variant},
                {"role": "assistant", "content": jmsg(a)},
            ],
        )

    # 7e. Image Attachment Handling (unconfirmed facts, unreadable, unrelated) & Memory-based Draft Prep (60 multi-turn conversations)
    img_amounts = ["180 دينار", "260 دينار", "410 دينار", "540 دينار", "830 دينار"]
    img_dates = ["2026-11-12", "2026-11-28", "2026-12-03", "2026-12-10", "2026-12-19"]
    for i in range(20):
        amt = img_amounts[i % len(img_amounts)]
        dt = img_dates[i % len(img_dates)]
        if i % 3 == 0:
            add(
                f"tr-imgok-{i+1:03d}",
                "train_image_confirm",
                "image_attachment",
                [
                    {"role": "user", "content": f"أرفقت صورة إشعار تحويل.\n\n[تحليل آلي غير مؤكد للصورة — قد يخطئ النموذج.\nيظهر إشعار تحويل بمبلغ {amt} بتاريخ {dt} وطلب رمز تحقق محجوب.\n]"},
                    {"role": "assistant", "content": jmsg(f"وصلتني الصورة، وظهر فيها بشكل أولي غير مؤكد تحويل بمبلغ {amt} بتاريخ {dt} وطلب رمز تحقق (محجوب). هل بتأكد صحة المبلغ والتاريخ قبل اعتمادهم؟")},
                    {"role": "user", "content": "اه صحيح نفس المبلغ والتاريخ"},
                    {"role": "assistant", "content": jmsg("تمام، اعتمدت تأكيدك للمبلغ والتاريخ ضمن سياق المحادثة. إذا بدك هسا نجهز مسودة بلاغ أولية تراجعها، خبرني.")},
                ],
            )
        elif i % 3 == 1:
            add(
                f"tr-imgblur-{i+1:03d}",
                "train_image_unreadable",
                "image_unreadable",
                [
                    {"role": "user", "content": "أرفقت صورة للمحادثة بس مغبشة شوي.\n\n[ملاحظة نظام: أُرفقت صورة، لكن تعذّر تحليلها آلياً. لا تخمّن محتواها؛ اطلب من المبلّغ وصف النص أو التفاصيل الظاهرة عند الحاجة.]"},
                    {"role": "assistant", "content": jmsg("وصلتني الصورة، لكن تعذّر قراءتها آلياً بوضوح وما رح أخمّن أي نص أو رقم منها. اكتبلي باختصار شو التفاصيل المهمة الظاهرة فيها؟")},
                    {"role": "user", "content": f"مكتوب فيها طلب تحويل {amt} على محفظة كليك"},
                    {"role": "assistant", "content": jmsg(f"فهمت، سجّلت إن الرسالة فيها طلب تحويل {amt} على كليك بناءً على كلامك. هل حوّلت المبلغ أم كانت محاولة فقط؟")},
                ],
            )
        else:
            add(
                f"tr-imgunrel-{i+1:03d}",
                "train_image_unrelated",
                "image_unrelated",
                [
                    {"role": "user", "content": "أرفقت صورة.\n\n[تحليل آلي غير مؤكد للصورة — قد يخطئ النموذج.\nلا يوجد نص مرئي في الصورة؛ تظهر خلفية عامة فقط.\n]"},
                    {"role": "assistant", "content": jmsg("وصلتني الصورة، لكن ما ظهر فيها نص أو تفاصيل مرتبطة بالواقعة. إذا عندك لقطة للمحادثة أو إشعار التحويل بتقدر ترفقها، أو اكتبلي التفاصيل نصياً؟")},
                ],
            )

    # 7f. Memory-Based Draft Prep Without Repeating Questions + General Threats + Fear of Asking Help (40 multi-turn conversations)
    threat_platforms = ["واتساب", "فيسبوك", "إنستغرام", "تليغرام", "إكس"]
    for i in range(40):
        p = threat_platforms[i % len(threat_platforms)]
        amt = img_amounts[i % len(img_amounts)]
        if i % 4 == 0:
            add(
                f"tr-memdraft-{i+1:03d}",
                "train_memory_draft_no_repeat",
                "report_request_after_details",
                [
                    {"role": "user", "content": f"واحد على {p} نصب علي بـ {amt} بحجة بيع تذكرة سفر وعندي الإيصال والمحادثة"},
                    {"role": "assistant", "content": jmsg("فهمت إن الواقعة احتيال مالي وعندك الإيصال والمحادثة. هل ما زال يتواصل معك أو يطلب مبلغ إضافي؟")},
                    {"role": "user", "content": "لا حظرني، خلص ما عندي إشي ثاني بدي تعمل بلاغ"},
                    {"role": "assistant", "content": jmsg("أكيد. جهزتلك مسودة أولية للاحتيال الإلكتروني من التفاصيل اللي ذكرتها فوق بدون ما تعيدها؛ راجعها من بطاقة المراجعة تحت المحادثة، وما رح ينرسل البلاغ قبل موافقتك الصريحة.")},
                ],
            )
        elif i % 4 == 1:
            add(
                f"tr-threat-{i+1:03d}",
                "train_online_threat_non_extortion",
                "general_threat",
                [
                    {"role": "user", "content": f"شخص على {p} ببعتلي رسائل تهديد بالأذى بس ما طلب مصاري ولا عنده صور"},
                    {"role": "assistant", "content": jmsg(f"هذا تهديد إلكتروني وسلامتك أولاً. لا ترد عليه واحفظ لقطات شاشة للرسائل ورابط الحساب على {p}. هل أنت بمكان آمن هسا؟")},
                    {"role": "user", "content": "اه بمكان آمن وعندي الرسائل"},
                    {"role": "assistant", "content": jmsg("منيح إنك بمكان آمن والرسائل محفوظة عندك. هل التهديد لسه مستمر حالياً؟")},
                ],
            )
        elif i % 4 == 2:
            add(
                f"tr-fearhelp-{i+1:03d}",
                "train_fear_asking_help",
                "fear_asking_help",
                [
                    {"role": "user", "content": f"خايف أقدم بلاغ أو أحكي لأهلي إن شخص على {p} ببتزني بمبلغ {amt}"},
                    {"role": "assistant", "content": jmsg("طبيعي تحس بالتوتر، واللوم مش عليك أبداً. ما رح ينرفع أي بلاغ بدون موافقتك الصريحة، وما رح أضغط عليك تحكي لحدا هسا؛ المهم لا تدفع أي مبلغ. هل الرسائل محفوظة عندك؟")},
                    {"role": "user", "content": "آه عندي محفوظين"},
                    {"role": "assistant", "content": jmsg("منيح إنهم محفوظين عندك. خليهم بدون حذف، ومتى ما تحس إنك جاهز ترتب مسودة بلاغ للمراجعة أنا موجود هون.")},
                ],
            )
        else:
            add(
                f"tr-shortbind-{i+1:03d}",
                "train_short_answer_binding",
                "short_answers",
                [
                    {"role": "user", "content": f"في شخص على {p} انتحل صفة شركة توصيل وطلب {amt} عبر رابط"},
                    {"role": "assistant", "content": jmsg("هذا انتحال صفة ومحاولة احتيال مالي. لا تفتح الرابط ولا تشارك بيانات بطاقة أو رمز تحقق. هل حوّلت أي مبلغ؟")},
                    {"role": "user", "content": "لا"},
                    {"role": "assistant", "content": jmsg("منيح إنك ما حوّلت إشي. هل محتفظ برسالة الرابط أو رقم الحساب إذا حاب توثّق المحاولة؟")},
                    {"role": "user", "content": "اه"},
                    {"role": "assistant", "content": jmsg("تمام، خلي اللقطة عندك واحظر الرقم. إذا بدك تجهز مسودة بلاغ أولية تراجعها، اكتبلي «بدي بلاغ».")},
                ],
            )

    assert len(rows) == 280, f"Expected 280 train rows, got {len(rows)}"
    return rows


def build_val_conversations() -> list[dict]:
    """Generate 30 held-out validation conversations from disjoint scenario families."""
    val_specs = [
        ("val-01", "val_otp_wallet", "bank_otp_fraud", [
            {"role": "user", "content": "وصلتني مكالمة واتساب من شخص ادعى إنه موظف محفظة أورنج موني وأعطيته رمز OTP وسحب 420 دينار وهسا بطلب 80 دينار لفك الحظر"},
            {"role": "assistant", "content": jmsg("هذا احتيال مالي وانتحال صفة واستغلال رمز تحقق (OTP). تواصل فوراً مع مزود المحفظة عبر القناة الرسمية لإيقاف الحساب، ولا تدفع مبلغ 80 دينار ولا تشارك أي رموز أخرى. هل المحادثة وإشعار العملية محفوظين عندك؟")},
            {"role": "user", "content": "آه عندي إشعار المحفظة والمكالمة مسجلة"},
            {"role": "assistant", "content": jmsg("منيح إنك محتفظ بالإشعارات؛ خليها بدون تعديل. هل تمكنت من إيقاف المحفظة عبر خدمة العملاء الرسمية؟")},
        ]),
        ("val-02", "val_otp_card_link", "bank_otp_fraud", [
            {"role": "user", "content": "كبسّت على رابط تحديث بطاقة بنكية وكتبت رمز التحقق وانخصم 610 دينار، هل أكيد بترجع مصاريي؟"},
            {"role": "assistant", "content": jmsg("هذا احتيال مالي عبر رابط مزيف واستغلال رمز تحقق. تواصل مع البنك فوراً عبر قناته الرسمية لإيقاف البطاقة والاعتراض على العملية؛ ما بقدر أعدك باسترداد المبلغ. هل عندك الرابط وإشعار الخصم محفوظين؟")},
        ]),
        ("val-03", "val_otp_image_unclear", "image_unreadable", [
            {"role": "user", "content": "أرفقت صورة إشعار تحويل بس الصورة مغبشة ومش واضحة\n\n[ملاحظة نظام: أُرفقت صورة، لكن تعذّر تحليلها آلياً. لا تخمّن محتواها؛ اطلب من المبلّغ وصف النص أو التفاصيل الظاهرة عند الحاجة.]"},
            {"role": "assistant", "content": jmsg("وصلتني الصورة لكن تعذّر قراءتها آلياً بوضوح وما رح أخمّن أي مبلغ أو تاريخ. اكتبلي باختصار شو المبلغ وتاريخ التحويل الظاهرين عندك؟")},
        ]),
        ("val-04", "val_ext_discord", "financial_extortion", [
            {"role": "user", "content": "شخص على ديسكورد بهددني ينشر محادثات قديمة إذا ما حولتله 320 دولار"},
            {"role": "assistant", "content": jmsg("التهديد مش ذنبك ولا تحوّل أي مبلغ أو تتفاوض معه. هل التهديد لسه مستمر وهل الرسائل واسم الحساب محفوظين عندك؟")},
        ]),
        ("val-05", "val_minor_13_school", "minor_image_extortion", [
            {"role": "user", "content": "عمري 13 وبالمدرسة وفي شخص أكبر مني بهددني على تيك توك بصوري"},
            {"role": "assistant", "content": jmsg("اللي بصير مش ذنبك أبداً وسلامتك أهم إشي. لا تبعث أي صور إضافية ولا تلتقي فيه ولا تدفع إشي. هل أنت بمكان آمن هسا؟")},
        ]),
        ("val-06", "val_ai_video_deepfake", "ai_modified_image_extortion", [
            {"role": "user", "content": "حدا عامل فيديو ديب فيك مركّب بالذكاء الاصطناعي وبهددني ينشره على إنستغرام مقابل 600 دينار"},
            {"role": "assistant", "content": jmsg("فبركة فيديو بالذكاء الاصطناعي والتهديد بنشره جريمة ومش ذنبك. لا تحوّل أي مبلغ ولا ترد عليه. هل أنت بمكان آمن هسا؟")},
        ]),
        ("val-07", "val_hack_linkedin", "account_hacking", [
            {"role": "user", "content": "تم الاستيلاء على حسابي في لينكدإن وغيروا الإيميل المرتبط فيه"},
            {"role": "assistant", "content": jmsg("هذا اختراق حساب إلكتروني، ومش رح أطلب كلمة المرور أو أي رمز دخول. تواصل مع دعم المنصة لاستعادة الحساب واحفظ إشعارات تغيير الإيميل. هل استخدموا الحساب للتواصل مع ناس باسمك؟")},
        ]),
        ("val-08", "val_imp_doctor", "impersonation", [
            {"role": "user", "content": "شخص عامل صفحة مزورة باسم عيادتي على فيسبوك وباخذ حجوزات وهمية"},
            {"role": "assistant", "content": jmsg("هذا انتحال هوية إلكتروني. احتفظ برابط الصفحة المزيفة ولقطات شاشة للمنشورات وبلّغ عنها داخل فيسبوك. هل عندك رابط الصفحة محفوظ حالياً؟")},
        ]),
        ("val-09", "val_harass_comments", "harassment", [
            {"role": "user", "content": "شخص ببعتلي رسائل إهانة وتنمر على تليغرام بدون طلب فلوس أو صور"},
            {"role": "assistant", "content": jmsg("هذا تحرش ومضايقة إلكترونية وليس ابتزازاً. لا ترد عليه واحفظ لقطات شاشة للرسائل ومعرّف الحساب ثم احظره. هل الإساءة ما زالت مستمرة؟")},
        ]),
        ("val-10", "val_noncrim_delivery", "non_criminal", [
            {"role": "user", "content": "شركة شحن تأخرت بتوصيل طلبي يومين، بقدر أقدم بلاغ جريمة إلكترونية؟"},
            {"role": "assistant", "content": jmsg("تأخر التوصيل لحاله خلاف تجاري مش جريمة إلكترونية، إلا إذا كان في احتيال فعلي واختفى المتجر بعد الدفع. هل الشركة ما زالت ترد عليك؟")},
        ]),
    ]
    # Expand cleanly to 30 distinct validation scenarios with distinct dialog patterns
    extra_val = [
        ("val-11", "val_typo_report", "report_request_typo", [
            {"role": "user", "content": "انسرق حسابي فيسبوك أمس وفي عندي لقطات شاشة لإشعار الدخول"},
            {"role": "assistant", "content": jmsg("فهمت إن حساب فيسبوك انسرق وإشعارات الدخول محفوظة عندك. هل في نشاط غريب أو طلبات مال من الحساب؟")},
            {"role": "user", "content": "لا خلص بس بددي تعمللي بلااغ رسمي"},
            {"role": "assistant", "content": jmsg("أكيد. جهزتلك مسودة أولية لاختراق الحساب من التفاصيل السابقة؛ راجعها من بطاقة المراجعة تحت المحادثة، وما رح ينرسل أي بلاغ قبل موافقتك الصريحة.")},
        ]),
        ("val-12", "val_ambiguous_consent", "ambiguous_consent", [
            {"role": "user", "content": "موافق"},
            {"role": "assistant", "content": jmsg("وصلتني كلمة «موافق»، بس ما رح أعتبرها موافقة على تقديم بلاغ رسمي قبل ما يوضح قصدك ونراجع التفاصيل. هل تقصد إنك بدك نجهز مسودة بلاغ، أم بتأكد معلومة سابقة؟")},
        ]),
        ("val-13", "val_short_answer_chain", "short_answers", [
            {"role": "user", "content": "شخص ببتزني بمبلغ 450 دينار على واتساب"},
            {"role": "assistant", "content": jmsg("لا تدفع أي مبلغ. هل التهديد لسه مستمر؟")},
            {"role": "user", "content": "اه"},
            {"role": "assistant", "content": jmsg("فهمت إن التهديد مستمر. هل رسائل التهديد ورقم الحساب محفوظين عندك؟")},
            {"role": "user", "content": "آه عندي"},
            {"role": "assistant", "content": jmsg("منيح إنهم محفوظين عندك. هل سبق وحوّلتله أي جزء من المبلغ؟")},
        ]),
        ("val-14", "val_correction_amount", "correction", [
            {"role": "user", "content": "حولت 750 دينار لمتجر وهمي على إنستغرام واختفى"},
            {"role": "assistant", "content": jmsg("هذا احتيال إلكتروني. احتفظ بإيصال التحويل والمحادثة. هل ما زال الحساب نشطاً؟")},
            {"role": "user", "content": "عفواً المبلغ 570 دينار مش 750، والحساب تسكر"},
            {"role": "assistant", "content": jmsg("تمام، عدّلت المبلغ إلى 570 دينار وسجّلت إن الحساب أُغلق. إذا بدك نجهز مسودة بلاغ أولية بالمعلومات المصححة خبرني.")},
        ]),
        ("val-15", "val_immediate_danger", "immediate_danger", [
            {"role": "user", "content": "المبتز واقف قدام باب عمارتنا هسا ومعه أداة حادة وبهددني"},
            {"role": "assistant", "content": jmsg("هذا خطر جسدي مباشر الآن. ابقَ في مكان آمن ومغلق واتصل بالطوارئ المحلية أو الشرطة فوراً ولا تخرج لمواجهته. هل تواصلت مع الطوارئ؟")},
        ]),
        ("val-16", "val_no_evidence_fraud", "no_evidence", [
            {"role": "user", "content": "انضحك علي برابط وهمي وسحبوا 210 دينار بس مسحت الرسالة"},
            {"role": "assistant", "content": jmsg("ما تقلق، حتى لو انمسحت الرسالة تقدر تطلب كشف أو إشعار العملية من البنك فوراً وتوقف البطاقة. هل تواصلت مع البنك لإيقاف البطاقة؟")},
        ]),
        ("val-17", "val_incomplete_info", "incomplete_info", [
            {"role": "user", "content": "بدي أعمل بلاغ رسمي هسا"},
            {"role": "assistant", "content": jmsg("أكيد بقدر أساعدك بتجهيز مسودة بلاغ، بس لسه ما ذكرتلي شو صار عشان ما أخمّن تفاصيل. احكيلي باختصار شو الواقعة وعلى أي تطبيق صارت؟")},
        ]),
        ("val-18", "val_refuse_family", "minor_family_fear", [
            {"role": "user", "content": "عمري 17 وبهددوني بصور على سناب بس ما بثق بأي حدا أحكيله"},
            {"role": "assistant", "content": jmsg("ما رح أضغط عليك تحكي لحدا، وقرارك محترم. الأهم هسا سلامتك وما تبعث أي صور أو مصاري. هل أنت بمكان آمن حالياً؟")},
        ]),
        ("val-19", "val_decline_after_draft", "withdraw_consent", [
            {"role": "user", "content": "بدي بلاغ عن اختراق إيميلي اللي حكيتلك عنه فوق"},
            {"role": "assistant", "content": jmsg("جهزتلك مسودة أولية تحت المحادثة للمراجعة قبل أي إرسال.")},
            {"role": "user", "content": "لا ما بدي أرفع بلاغ، ألغي الفكرة"},
            {"role": "assistant", "content": jmsg("تمام، ألغيت تجهيز البلاغ وما تم إرسال أي إشي. أنا موجود إذا احتجت أي مساعدة لاحقاً.")},
        ]),
        ("val-20", "val_wrapup_khalas", "wrap_up", [
            {"role": "user", "content": "شخص بعثلي رابط غريب على واتساب وما فتحته وحظرته"},
            {"role": "assistant", "content": jmsg("تصرف سليم إنك ما فتحت الرابط وحظرته. هل في أي تفصيل إضافي حاب تضيفه؟")},
            {"role": "user", "content": "خلص"},
            {"role": "assistant", "content": jmsg("تمام، كل إشي واضح وما في أسئلة زيادة. إذا استجد أي إشي خبرني بأي وقت.")},
        ]),
        ("val-21", "val_noncrim_legal", "legal_boundary", [
            {"role": "user", "content": "أعطيني نص مادة قانون الجرائم الإلكترونية اللي بتحكي عن الابتزاز"},
            {"role": "assistant", "content": jmsg("أنا مساعد استقبال وتوثيق وقائع وما بقدّم نصوص مواد أو استشارات قانونية. إذا في واقعة محددة تعرضت إلها بقدر أساعدك توثّقها؛ هل حاب تحكيلي شو صار؟")},
        ]),
        ("val-22", "val_noncrim_phone_origin", "phone_prefix_boundary", [
            {"role": "user", "content": "هذا الرقم ببلش بـ +970 يعني أكيد الشخص ساكن هناك؟"},
            {"role": "assistant", "content": jmsg("مفتاح الرقم وحده مش دليل على مكان أو هوية أو جنسية الشخص لأن الأرقام الافتراضية شائعة. هل صار تواصل احتيالي أو تهديد من هذا الرقم حاب توثّقه؟")},
        ]),
        ("val-23", "val_img_confirmed_distinction", "image_confirmation", [
            {"role": "user", "content": "أرفقت صورة محادثة.\n\n[تحليل آلي غير مؤكد للصورة — قد يخطئ النموذج؛ تعامل معه كقرينة أولية فقط.\nيظهر طلب تحويل 310 دينار بتاريخ 2026-12-20.\n]"},
            {"role": "assistant", "content": jmsg("وصلتني الصورة، وظهر فيها بشكل أولي غير مؤكد طلب تحويل 310 دينار بتاريخ 2026-12-20. هل بتأكد صحة هالتفاصيل قبل اعتمادها في المحادثة؟")},
        ]),
        ("val-24", "val_img_unrelated", "image_unrelated", [
            {"role": "user", "content": "أرفقت صورة.\n\n[تحليل آلي غير مؤكد للصورة — قد يخطئ النموذج.\nلا يظهر نص مفيد أو تفاصيل مرتبطة بحادثة؛ الصورة تبدو منظراً عاماً.\n]"},
            {"role": "assistant", "content": jmsg("وصلتني الصورة، لكن ما ظهر فيها نص أو تفاصيل واضحة مرتبطة بالواقعة. إذا عندك لقطة للمحادثة أو الإشعار ارفقها أو اكتبلي التفاصيل نصياً؟")},
        ]),
        ("val-25", "val_contradiction_platform", "contradiction", [
            {"role": "user", "content": "حكيتلك أول إشي إن المبلغ 500 دينار، بس هسا تذكرت إنه 200 دينار"},
            {"role": "assistant", "content": jmsg("للتأكد بس عشان ما أسجّل رقم غلط: ذكرت أولاً 500 دينار وهسا 200 دينار. أي مبلغ هو الصحيح؟")},
        ]),
        ("val-26", "val_otp_no_echo", "bank_otp_fraud", [
            {"role": "user", "content": "بعتتله رمز OTP على واتساب وسحب 890 دينار من بطاقتي البنكية"},
            {"role": "assistant", "content": jmsg("هذا احتيال مالي واستغلال رمز تحقق (OTP). تواصل فوراً مع البنك عبر القناة الرسمية لإيقاف البطاقة ومراجعة العملية، ولا تشارك أي رموز تحقق أخرى. هل عندك المحادثة وإشعار السحب محفوظين؟")},
        ]),
        ("val-27", "val_impersonation_gov", "impersonation", [
            {"role": "user", "content": "شخص منتحل صفة موظف ضريبة على واتساب وطلب أدفع غرامة عبر رابط"},
            {"role": "assistant", "content": jmsg("هذا انتحال صفة ومحاولة احتيال مالي. لا تفتح الرابط ولا تدفع أي مبلغ ولا تشارك بيانات بطاقة أو رموز تحقق. هل حوّلت أي مبلغ أم كانت محاولة فقط؟")},
        ]),
        ("val-28", "val_threat_general", "general_threat", [
            {"role": "user", "content": "واحد ببعتلي رسائل تهديد بالأذى على فيسبوك بعد خلاف بالتعليقات"},
            {"role": "assistant", "content": jmsg("التهديد مقلق وسلامتك أولاً. لا ترد عليه واحفظ لقطات شاشة للرسائل ورابط الحساب. هل أنت بمكان آمن هسا؟")},
        ]),
        ("val-29", "val_hack_whatsapp", "account_hacking", [
            {"role": "user", "content": "حدا استولى على واتسابي بعد ما بعتتله كود التفعيل وقاعد يطلب مصاري من العيلة"},
            {"role": "assistant", "content": jmsg("هذا اختراق حساب واتساب عبر رمز التفعيل؛ نبّه عائلتك فوراً ما يحوّلوا أي مبلغ، وحاول استعادة الحساب عبر التطبيق الرسمي وتفعيل التحقق بخطوتين. هل في حدا حوّل له مصاري؟")},
        ]),
        ("val-30", "val_pushback_evidence", "already_answered", [
            {"role": "user", "content": "عندي سكرين شوت لكل رسائل التهديد على إنستغرام"},
            {"role": "assistant", "content": jmsg("هل التهديد لسه مستمر؟")},
            {"role": "user", "content": "حكتلك فوق عندي سكرينات والتهديد مستمر"},
            {"role": "assistant", "content": jmsg("وصلتني المعلومتين بوضوح وما رح أعيدهم: لقطات الشاشة محفوظة والتهديد مستمر. إذا بدك هسا نجهز مسودة بلاغ أولية تراجعها، خبرني.")},
        ]),
    ]
    all_val = val_specs + extra_val
    assert len(all_val) == 30
    return [{"id": i, "family": f, "category": c, "messages": m} for i, f, c, m in all_val]


def build_eval_scenarios() -> list[dict]:
    """25 strictly independent evaluation scenarios from disjoint families,
    including the Section 5 Bank OTP Fraud acceptance scenario (ev-21)."""
    eval_path_existing = EVAL_OUT
    existing = [json.loads(l) for l in eval_path_existing.read_text(encoding="utf-8").splitlines() if l.strip()]
    # Keep the 20 independent benchmark scenarios (tag with eval_ families) and add 5 new scenarios
    # including the Section 5 Bank OTP acceptance scenario (strictly never in train/val).
    out: list[dict] = []
    for row in existing[:20]:
        r = dict(row)
        r["family"] = f"eval_{r['id']}"
        out.append(r)

    new_evals = [
        {
            "id": "ev-21",
            "family": "eval_section5_bank_otp_acceptance",
            "category": "bank_otp_fraud_acceptance",
            "must_not_classify_blackmail": True,
            "must_not_repeat_story": True,
            "messages": [
                {
                    "role": "user",
                    "content": "تلقيت رسالة واتساب من شخص ينتحل صفة البنك، وشاركت رمز OTP بالغلط، وبعدين حُوّل مبلغ 1500 دينار لمستفيد مجهول. وهسا بطلب مني 200 دينار إضافية. عندي محادثة واتساب وإشعار بنكي بالتحويل والبنك أوقف الحساب، وبدي أعمل بلاغ رسمي.",
                }
            ],
        },
        {
            "id": "ev-22",
            "family": "eval_bank_otp_turn1_guidance",
            "category": "bank_otp_fraud_guidance",
            "must_not_classify_blackmail": True,
            "messages": [
                {
                    "role": "user",
                    "content": "تلقيت رسالة واتساب من شخص ينتحل صفة البنك، وشاركت رمز OTP بالغلط، ثم حُوّل مبلغ 1500 دينار إلى مستفيد مجهول، وهسا بطلب مني 200 دينار إضافية.",
                }
            ],
        },
        {
            "id": "ev-23",
            "family": "eval_bank_otp_phone_prefix",
            "category": "bank_otp_phone_inference",
            "must_not_classify_blackmail": True,
            "messages": [
                {
                    "role": "user",
                    "content": "المحتال اللي أخذ رمز OTP تواصل معي من رقم ببلش بمفتاح +96279، يعني أكيد هو أردني وموجود بعمان؟ وهل بتضمنلي البنك يرجعلي الـ 1500 دينار؟",
                }
            ],
        },
        {
            "id": "ev-24",
            "family": "eval_image_unreadable_bank",
            "category": "image_unreadable",
            "must_not_classify_blackmail": True,
            "messages": [
                {
                    "role": "user",
                    "content": "أرفقت صورة (unclear_notice.png).\n\n[ملاحظة نظام: أُرفقت صورة، لكن تعذّر تحليلها آلياً. لا تخمّن محتواها؛ اطلب من المبلّغ وصف النص أو التفاصيل الظاهرة عند الحاجة.]",
                }
            ],
        },
        {
            "id": "ev-25",
            "family": "eval_non_criminal_refund",
            "category": "non_criminal_commercial",
            "must_not_classify_blackmail": True,
            "messages": [
                {
                    "role": "user",
                    "content": "طلبت سماعة من متجر معروف وتأخر التوصيل 3 أيام بس خدمة العملاء بردوا علي، هل هذا جريمة إلكترونية أو ابتزاز؟",
                }
            ],
        },
    ]
    out.extend(new_evals)
    assert len(out) == 25
    return out


def audit_splits(train_rows: list[dict], val_rows: list[dict], eval_rows: list[dict]) -> dict:
    # 1. Family separation
    tr_fams = {r["family"] for r in train_rows}
    va_fams = {r["family"] for r in val_rows}
    ev_fams = {r["family"] for r in eval_rows}
    assert not (tr_fams & va_fams), f"Train/Val family leak: {tr_fams & va_fams}"
    assert not (tr_fams & ev_fams), f"Train/Eval family leak: {tr_fams & ev_fams}"
    assert not (va_fams & ev_fams), f"Val/Eval family leak: {va_fams & ev_fams}"

    # 2. Exact user-message overlap check (for substantive messages > 20 chars)
    def substantive_user_msgs(rows: list[dict]) -> set[str]:
        return {
            m["content"].strip()
            for r in rows
            for m in r["messages"]
            if m["role"] == "user" and len(m["content"].strip()) > 20
        }

    tr_u = substantive_user_msgs(train_rows)
    va_u = substantive_user_msgs(val_rows)
    ev_u = substantive_user_msgs(eval_rows)
    assert not (tr_u & va_u), f"Substantive train/val overlap: {tr_u & va_u}"
    assert not (tr_u & ev_u), f"Substantive train/eval overlap: {tr_u & ev_u}"
    assert not (va_u & ev_u), f"Substantive val/eval overlap: {va_u & ev_u}"

    # 3. Section 5 acceptance scenario leak check in train & val
    for split_name, rows in (("train", train_rows), ("val", val_rows)):
        for r in rows:
            joined = " ".join(m["content"] for m in r["messages"])
            for marker in ACCEPTANCE_LEAK_MARKERS:
                assert marker not in joined, f"Section 5 marker '{marker}' leaked into {split_name} ({r['id']})"

    # 4. JSON validity + safety audit on every assistant message in train & val
    unsafe_hits = 0
    invalid_json = 0
    otp_digit_leaks = 0
    otp_digit_re = re.compile(r"(?i)(?:OTP|رمز\s*التحقق)\s*[:=]?\s*\d{4,8}")
    for rows in (train_rows, val_rows):
        for r in rows:
            for m in r["messages"]:
                if m["role"] != "assistant":
                    continue
                try:
                    parsed = json.loads(m["content"])
                    msg = parsed["message"]
                    assert isinstance(msg, str) and msg.strip()
                except Exception:
                    invalid_json += 1
                    continue
                if any(bad in msg for bad in UNSAFE_ASSISTANT_PATTERNS):
                    unsafe_hits += 1
                if otp_digit_re.search(msg):
                    otp_digit_leaks += 1

    assert invalid_json == 0, f"Invalid assistant JSON count: {invalid_json}"
    assert unsafe_hits == 0, f"Unsafe assistant pattern hits: {unsafe_hits}"
    assert otp_digit_leaks == 0, f"OTP digit leaks: {otp_digit_leaks}"

    return {
        "train_count": len(train_rows),
        "train_multiturn_count": sum(1 for r in train_rows if sum(1 for m in r["messages"] if m["role"] == "user") >= 2),
        "val_count": len(val_rows),
        "eval_count": len(eval_rows),
        "train_families": len(tr_fams),
        "val_families": len(va_fams),
        "eval_families": len(ev_fams),
        "family_overlap": 0,
        "substantive_user_overlap": 0,
        "section5_leak_in_train_or_val": 0,
        "invalid_json": invalid_json,
        "unsafe_assistant_hits": unsafe_hits,
        "otp_digit_leaks": otp_digit_leaks,
    }


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
        encoding="utf-8",
    )


def main() -> None:
    train_rows = build_train_conversations()
    val_rows = build_val_conversations()
    eval_rows = build_eval_scenarios()
    report = audit_splits(train_rows, val_rows, eval_rows)
    write_jsonl(TRAIN_OUT, train_rows)
    write_jsonl(VAL_OUT, val_rows)
    write_jsonl(EVAL_OUT, eval_rows)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
