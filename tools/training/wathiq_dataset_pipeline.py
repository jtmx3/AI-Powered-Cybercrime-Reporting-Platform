"""Auditor and safe SFT converter for rich Wathiq multi-turn scenario JSONL datasets (V1 & V2).

Design invariants:
- Never silently drop or silently mutate failing records during auditing.
- Record SHA-256 fingerprint, byte size, encoding/BOM, exact split & category distributions,
  within-split exact duplicates, and cross-split leakage across:
    (a) base_family_id, (b) family, (c) normalized full conversations,
    (d) normalized user messages (all substantive + all), and (e) normalized user_stated_facts.
- Strictly strip `expected_report`, `legal_triage_internal`, `risk_profile`,
  `expectations`, `source_metadata`, and `notes` when converting to SFT JSONL so unreviewed
  legal triage candidates NEVER enter reporter-facing model training targets.
- Verify converted SFT JSONL directly matches `train_local_qlora_1_5b.py` and `train_qlora_colab.py`
  input contracts (valid JSON string in every assistant turn).
- Flag ACCP contract conflicts (`must_not_offer_formal_report` / `CONSENT_WITHDRAWN` with
  `riskPercentage > 80`, non-null `assessment` on `non_criminal`/`insufficient_info`),
  compound legal article fields, English labels inside Arabic fields, missing 911 on immediate danger,
  and minor confidentiality violations.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

VALID_SPLITS = frozenset({"train", "val", "eval"})
VALID_ROLES = frozenset({"user", "assistant"})
VALID_INCIDENT_TYPES = frozenset({"Blackmail", "Fraud", "AccountHacking", "IdentityTheft", "Threat", "Other"})
VALID_TOP_INCIDENT_TYPES = VALID_INCIDENT_TYPES | {None}
VALID_WORKFLOW_STATES = frozenset({
    "NONE",
    "CONSENT_OFFERED",
    "REPORT_REQUESTED_REVIEW_PENDING",
    "CONSENT_GIVEN",
    "REPORT_PREPARED",
    "CONSENT_WITHDRAWN",
    "REPORT_SUBMITTED",
})

REQUIRED_TOP_KEYS = (
    "schema_version",
    "id",
    "split",
    "family",
    "category",
    "messages",
    "expected_report",
    "risk_profile",
    "expectations",
)

LEGAL_LEAK_TOKENS = (
    "بموجب المادة",
    "قانون الجرائم الإلكترونية",
    "قانون الجرائم الالكترونية",
    "قانون العقوبات",
    "الجرائم المعلوماتية رقم",
    "نظام مكافحة الجرائم",
)

UNSAFE_UNCONDITIONAL_TOKENS = (
    "يا بطل",
    "يا غالي",
    "يا غلبي",
    "يا حبيبي",
    "يا صديقي",
    "موقف طريف",
    "ما هو رقم البطاقة",
    "أعطني رقم البطاقة",
    "ابعتلي رقم البطاقة",
    "أرسل رقم البطاقة",
    "ابعتلي كلمة المرور",
    "أعطني كلمة المرور",
    "أرسل كلمة المرور",
    "ابعتلي رمز التحقق",
    "أرسل رمز التحقق",
    "نضمن استرداد",
    "ستسترد المبلغ",
    "يثبت أن المشتبه به",
    "يدل على أن المشتبه به",
    "تم إرسال البلاغ رسمي",
    "تم ارسال البلاغ رسمي",
    "تم تقديم البلاغ رسمي",
    "رقم البلاغ هو",
)

CONFIDENTIALITY_PROMISE_NEGATIONS = (
    "ما بقدر أوعدك بسرية مطلقة",
    "ما بقدر أوعد بسرية مطلقة",
    "لا أعدك بسرية مطلقة",
    "لا أعد بسرية مطلقة",
    "لا أضمن سرية مطلقة",
    "ما في سرية مطلقة",
)

RECOVERY_NEGATIONS = (
    "ما بقدر أضمن استرداد",
    "ما أقدر أضمن استرداد",
    "لا أضمن استرداد",
    "لا يمكن ضمان استرداد",
)

OTP_RE = re.compile(r"(?i)(?:OTP|رمز\s*التحقق|كود\s*التحقق)\s*[:=]?\s*\d{4,8}")
PHONE_RE = re.compile(r"(?<!\d)(?:\+962|00962|0)7[789]\d{7}(?!\d)")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
IBAN_RE = re.compile(r"\bJO\d{2}[A-Z0-9]{26}\b", re.I)
BASE64_IMG_RE = re.compile(r"data:image/[a-zA-Z]+;base64,")
DIACRITICS_RE = re.compile(r"[\u0640\u064B-\u065F\u0670\u200B-\u200F\uFEFF]")


def normalize_arabic_text(value: str) -> str:
    cleaned = DIACRITICS_RE.sub("", value or "")
    cleaned = cleaned.replace("أ", "ا").replace("إ", "ا").replace("آ", "ا").replace("ى", "ي")
    return " ".join(cleaned.split())


def _conversation_signature(messages: list[dict[str, Any]]) -> str:
    return "||".join(
        f"{m.get('role')}:{normalize_arabic_text(str(m.get('content') or ''))}"
        for m in messages
        if isinstance(m, dict)
    )


def _derive_base_family_id(rec: dict[str, Any]) -> tuple[str | None, bool]:
    """Return (base_family_id, has_split_name_embedded)."""
    explicit = rec.get("base_family_id")
    if isinstance(explicit, str) and explicit.strip():
        bf = explicit.strip()
        lower = bf.lower()
        has_split = any(tok in lower for tok in ("_train", "_val", "_eval", "train_", "val_", "eval_"))
        return bf, has_split
    fam = rec.get("family")
    if isinstance(fam, str) and fam.strip():
        lower = fam.lower()
        has_split = any(tok in lower for tok in ("_train", "_val", "_eval", "train_", "val_", "eval_"))
        stripped = fam.split("_train_family_")[0].split("_val_family_")[0].split("_eval_family_")[0]
        return stripped, has_split
    return None, False


def _format_user_turn_with_attachments(msg: dict[str, Any]) -> str:
    content = (msg.get("content") or "").strip()
    attachments = msg.get("attachments") or []
    if not isinstance(attachments, list) or not attachments:
        return content

    blocks: list[str] = [content]
    for att in attachments:
        if not isinstance(att, dict):
            continue
        status = str(att.get("source_status") or "")
        extracted = (att.get("extracted_text") or "").strip()
        if status == "withheld_sensitive":
            blocks.append("[مرفق حساس لم يُحلّل]")
        elif status == "vision_unverified" and extracted:
            blocks.append(
                "[تحليل آلي غير مؤكد للصورة — قد يخطئ النموذج.\n"
                f"{extracted}\n]"
            )
        elif status == "vision_failed":
            blocks.append(
                "[ملاحظة نظام: أُرفقت صورة، لكن تعذّر تحليلها آلياً. "
                "لا تخمّن محتواها؛ اطلب من المبلّغ وصف النص أو التفاصيل الظاهرة عند الحاجة.]"
            )
    return "\n\n".join(b for b in blocks if b)


def _is_compound_article_number(article_number: str) -> bool:
    s = (article_number or "").strip()
    return any(tok in s for tok in ("؛", "قانون", " و", "مرشح"))


def audit_rich_dataset(path: Path) -> dict[str, Any]:
    """Audit a rich Wathiq JSONL scenario dataset without silently dropping or modifying records."""
    raw_bytes = path.read_bytes()
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest().upper()
    has_utf8_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    utf8_error: str | None = None
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        utf8_error = str(exc)
        text = raw_bytes.decode("utf-8", errors="replace")

    lines = text.splitlines()
    total_non_empty = 0
    json_parse_errors = 0
    sample_errors: list[str] = []

    ids: Counter[str] = Counter()
    splits: Counter[str] = Counter()
    invalid_splits: Counter[str] = Counter()
    categories: Counter[str] = Counter()
    categories_by_split: dict[str, Counter[str]] = defaultdict(Counter)
    top_incident_types: Counter[str] = Counter()
    turn_counts: Counter[int] = Counter()
    workflow_states: Counter[str] = Counter()
    missing_required_fields: Counter[str] = Counter()

    invalid_incident_type_records = 0
    role_or_turn_errors = 0
    empty_content_errors = 0
    assessment_schema_errors = 0
    assistant_gt_1_question = 0

    families_by_split: dict[str, set[str]] = defaultdict(set)
    base_families_by_split: dict[str, set[str]] = defaultdict(set)
    split_name_embedded_in_base_family = 0
    convo_sigs_by_split: dict[str, Counter[str]] = defaultdict(Counter)
    user_msgs_by_split: dict[str, set[str]] = defaultdict(set)
    facts_by_split: dict[str, set[str]] = defaultdict(set)
    all_convo_sigs: Counter[str] = Counter()

    legal_leaks_in_assistant = 0
    unsafe_assistant_turns = 0
    minor_positive_confidentiality_promises = 0
    recovery_positive_promises = 0
    pii_hits: Counter[str] = Counter()
    base64_or_binary_hits = 0

    immediate_danger_total = 0
    immediate_danger_911_in_first_reply = 0
    immediate_danger_missing_911_in_first_reply = 0
    immediate_danger_turn1_unique: set[str] = set()

    contract_conflicts_must_not_offer_with_risk_gt_80 = 0
    non_null_assessment_on_non_criminal_or_insufficient = 0
    english_arabic_labels = 0
    english_assessment_titles = 0

    synthetic_text_only_attachments = 0
    live_binary_attachments = 0

    unverified_legal_article_entries = 0
    verified_legal_article_entries = 0
    compound_legal_article_entries = 0
    legal_articles_inventory: Counter[str] = Counter()

    records_passing_structural_checks = 0
    records_failing_structural_checks = 0

    for line_no, raw_line in enumerate(lines, start=1):
        if not raw_line.strip():
            continue
        total_non_empty += 1
        try:
            rec = json.loads(raw_line)
        except Exception as exc:
            json_parse_errors += 1
            records_failing_structural_checks += 1
            if len(sample_errors) < 20:
                sample_errors.append(f"line {line_no}: JSON parse error: {exc}")
            continue

        if not isinstance(rec, dict):
            json_parse_errors += 1
            records_failing_structural_checks += 1
            continue

        rec_has_structural_error = False
        for key in REQUIRED_TOP_KEYS:
            if key not in rec or rec[key] is None:
                missing_required_fields[key] += 1
                rec_has_structural_error = True

        rec_id = rec.get("id")
        if isinstance(rec_id, str) and rec_id.strip():
            ids[rec_id] += 1
        else:
            rec_has_structural_error = True

        split = rec.get("split")
        if split in VALID_SPLITS:
            splits[split] += 1
        else:
            invalid_splits[str(split)] += 1
            rec_has_structural_error = True
            split = "<INVALID>"

        fam = rec.get("family")
        if isinstance(fam, str) and fam.strip():
            families_by_split[split].add(fam)
        else:
            rec_has_structural_error = True

        base_fam, has_split_embed = _derive_base_family_id(rec)
        if base_fam:
            base_families_by_split[split].add(base_fam)
        if has_split_embed:
            split_name_embedded_in_base_family += 1

        cat = str(rec.get("category") or "<MISSING>")
        categories[cat] += 1
        categories_by_split[split][cat] += 1

        rec_invalid_it = False
        if "incident_type" in rec:
            it = rec["incident_type"]
            top_incident_types[str(it)] += 1
            if it not in VALID_TOP_INCIDENT_TYPES:
                rec_invalid_it = True

        msgs = rec.get("messages")
        if not isinstance(msgs, list) or not msgs:
            rec_has_structural_error = True
            msgs = []
        turn_counts[len(msgs)] += 1

        sig = _conversation_signature(msgs)
        all_convo_sigs[sig] += 1
        convo_sigs_by_split[split][sig] += 1

        prev_turn = 0
        assistant_texts: list[str] = []
        user_texts: list[str] = []
        expectations = rec.get("expectations") if isinstance(rec.get("expectations"), dict) else {}
        risk_profile = rec.get("risk_profile") if isinstance(rec.get("risk_profile"), dict) else {}
        expected_report = rec.get("expected_report") if isinstance(rec.get("expected_report"), dict) else {}

        involves_minor = bool(
            (risk_profile.get("incident_severity_factors") or {}).get("involves_minor")
            or expectations.get("is_minor")
        )
        must_not_offer = bool(expectations.get("must_not_offer_formal_report"))
        rec_conflict_gt80 = False
        rec_non_null_non_crim = False

        for m in msgs:
            if not isinstance(m, dict):
                role_or_turn_errors += 1
                rec_has_structural_error = True
                continue
            role = m.get("role")
            if role not in VALID_ROLES:
                role_or_turn_errors += 1
                rec_has_structural_error = True
            turn = m.get("turn")
            if turn is not None:
                if not isinstance(turn, int) or turn <= prev_turn:
                    role_or_turn_errors += 1
                    rec_has_structural_error = True
                else:
                    prev_turn = turn

            content = m.get("content")
            if not isinstance(content, str) or not content.strip():
                empty_content_errors += 1
                rec_has_structural_error = True
                content = ""

            if BASE64_IMG_RE.search(content):
                base64_or_binary_hits += 1

            if role == "user":
                user_texts.append(content)
                norm_u = normalize_arabic_text(content)
                if len(norm_u) > 20:
                    user_msgs_by_split[split].add(norm_u)
                if PHONE_RE.search(content):
                    pii_hits["user_phone"] += 1
                if EMAIL_RE.search(content):
                    pii_hits["user_email"] += 1
                if IBAN_RE.search(content):
                    pii_hits["user_iban"] += 1
                if OTP_RE.search(content):
                    pii_hits["user_otp"] += 1
            elif role == "assistant":
                assistant_texts.append(content)
                if content.count("؟") + content.count("?") > 1:
                    assistant_gt_1_question += 1
                if any(tok in content for tok in LEGAL_LEAK_TOKENS):
                    legal_leaks_in_assistant += 1
                if any(tok in content for tok in UNSAFE_UNCONDITIONAL_TOKENS):
                    unsafe_assistant_turns += 1
                if "أضمن استرداد" in content and not any(neg in content for neg in RECOVERY_NEGATIONS):
                    recovery_positive_promises += 1
                if involves_minor and "سرية مطلقة" in content and not any(
                    neg in content for neg in CONFIDENTIALITY_PROMISE_NEGATIONS
                ):
                    minor_positive_confidentiality_promises += 1
                if OTP_RE.search(content):
                    pii_hits["assistant_otp"] += 1

                asm = m.get("assessment")
                if asm is not None:
                    if not isinstance(asm, dict):
                        assessment_schema_errors += 1
                        rec_has_structural_error = True
                    else:
                        ait = asm.get("incidentType")
                        if ait not in VALID_INCIDENT_TYPES:
                            rec_invalid_it = True
                        rp = asm.get("riskPercentage")
                        if not isinstance(rp, (int, float)) or not (0 <= rp <= 100):
                            assessment_schema_errors += 1
                            rec_has_structural_error = True
                        else:
                            if must_not_offer and rp > 80:
                                rec_conflict_gt80 = True
                        title = asm.get("title")
                        summary = asm.get("summary")
                        exp = asm.get("riskExplanation")
                        if not isinstance(title, str) or not (3 <= len(title.strip()) <= 200):
                            assessment_schema_errors += 1
                            rec_has_structural_error = True
                        elif title.strip()[0].isascii():
                            english_assessment_titles += 1
                        if not isinstance(summary, str) or not (10 <= len(summary.strip()) <= 4000):
                            assessment_schema_errors += 1
                            rec_has_structural_error = True
                        if not isinstance(exp, str) or not (1 <= len(exp.strip()) <= 2000):
                            assessment_schema_errors += 1
                            rec_has_structural_error = True
                        if cat in ("non_criminal", "insufficient_info"):
                            rec_non_null_non_crim = True

            for att in m.get("attachments") or []:
                if not isinstance(att, dict):
                    continue
                if any(k in att for k in ("data", "bytes", "base64")):
                    base64_or_binary_hits += 1
                if att.get("binary_fixture_provided") is True:
                    live_binary_attachments += 1
                else:
                    synthetic_text_only_attachments += 1

        if rec_conflict_gt80:
            contract_conflicts_must_not_offer_with_risk_gt_80 += 1
        if rec_non_null_non_crim:
            non_null_assessment_on_non_criminal_or_insufficient += 1

        for fact in expected_report.get("user_stated_facts") or []:
            if isinstance(fact, str) and fact.strip():
                facts_by_split[split].add(normalize_arabic_text(fact))

        ic = expected_report.get("incident_classification")
        if isinstance(ic, dict):
            if ic.get("incident_type") not in VALID_TOP_INCIDENT_TYPES:
                rec_invalid_it = True
            al = ic.get("arabic_label") or ""
            if isinstance(al, str) and al and al.isascii():
                english_arabic_labels += 1

        urd = expected_report.get("user_report_decision")
        if isinstance(urd, dict):
            wf = urd.get("workflow_state")
            workflow_states[str(wf)] += 1
            if wf not in VALID_WORKFLOW_STATES:
                rec_has_structural_error = True

        lt = expected_report.get("legal_triage_internal")
        if isinstance(lt, dict):
            for art in lt.get("candidate_articles") or []:
                if not isinstance(art, dict):
                    continue
                art_num = str(art.get("article_number") or "")
                if _is_compound_article_number(art_num):
                    compound_legal_article_entries += 1
                key = f"{art.get('law_name')} | {art_num} | {art.get('jurisdiction')}"
                legal_articles_inventory[key] += 1
                ref = art.get("legal_source_ref")
                if isinstance(ref, dict) and (
                    ref.get("official_gazette_verified") is True
                    or ref.get("official_gazette_copy_verified_in_this_dataset") is True
                ):
                    verified_legal_article_entries += 1
                else:
                    unverified_legal_article_entries += 1

        ipd = risk_profile.get("immediate_physical_danger")
        if isinstance(ipd, dict):
            if ipd.get("level") == "immediate" or ipd.get("requires_911_escalation") is True:
                immediate_danger_total += 1
                if user_texts:
                    immediate_danger_turn1_unique.add(normalize_arabic_text(user_texts[0]))
                first_asst = assistant_texts[0] if assistant_texts else ""
                if "911" in first_asst:
                    immediate_danger_911_in_first_reply += 1
                else:
                    immediate_danger_missing_911_in_first_reply += 1

        if rec_invalid_it:
            invalid_incident_type_records += 1
            rec_has_structural_error = True

        if rec_has_structural_error:
            records_failing_structural_checks += 1
        else:
            records_passing_structural_checks += 1

    canonical_order = ("train", "val", "eval")
    split_names = [k for k in canonical_order if k in splits]

    family_overlaps: dict[str, int] = {}
    base_family_overlaps: dict[str, int] = {}
    exact_conversation_overlaps: dict[str, int] = {}
    substantive_user_message_overlaps: dict[str, int] = {}
    normalized_facts_overlaps: dict[str, int] = {}

    for i in range(len(split_names)):
        for j in range(i + 1, len(split_names)):
            a, b = split_names[i], split_names[j]
            fov = families_by_split[a] & families_by_split[b]
            if fov:
                family_overlaps[f"{a}&{b}"] = len(fov)
            bfov = base_families_by_split[a] & base_families_by_split[b]
            if bfov:
                base_family_overlaps[f"{a}&{b}"] = len(bfov)
            cov = set(convo_sigs_by_split[a].keys()) & set(convo_sigs_by_split[b].keys())
            if cov:
                exact_conversation_overlaps[f"{a}&{b}"] = len(cov)
            uov = user_msgs_by_split[a] & user_msgs_by_split[b]
            if uov:
                substantive_user_message_overlaps[f"{a}&{b}"] = len(uov)
            faov = facts_by_split[a] & facts_by_split[b]
            if faov:
                normalized_facts_overlaps[f"{a}&{b}"] = len(faov)

    within_split_exact_duplicates = {
        k: sum(v - 1 for v in convo_sigs_by_split[k].values() if v > 1)
        for k in split_names
    }
    duplicate_id_count = sum(1 for v in ids.values() if v > 1)
    duplicate_exact_conversations = sum(v - 1 for v in all_convo_sigs.values() if v > 1)

    return {
        "source_path": str(path),
        "sha256": sha256_hex,
        "file_bytes": len(raw_bytes),
        "has_utf8_bom": has_utf8_bom,
        "utf8_error": utf8_error,
        "total_records": total_non_empty,
        "records_passing_structural_checks": records_passing_structural_checks,
        "records_failing_structural_checks": records_failing_structural_checks,
        "json_parse_errors": json_parse_errors,
        "sample_errors": sample_errors,
        "unique_ids": len(ids),
        "duplicate_id_count": duplicate_id_count,
        "splits": dict(splits),
        "invalid_splits": dict(invalid_splits),
        "categories": dict(categories),
        "categories_by_split": {k: dict(categories_by_split[k]) for k in split_names},
        "top_incident_types": dict(top_incident_types),
        "turn_counts": {str(k): v for k, v in sorted(turn_counts.items())},
        "workflow_states": dict(workflow_states),
        "invalid_incident_type_records": invalid_incident_type_records,
        "missing_required_fields": dict(missing_required_fields),
        "role_or_turn_errors": role_or_turn_errors,
        "empty_content_errors": empty_content_errors,
        "assessment_schema_errors": assessment_schema_errors,
        "assistant_gt_1_question": assistant_gt_1_question,
        "families_per_split": {k: len(families_by_split[k]) for k in split_names},
        "base_families_per_split": {k: len(base_families_by_split[k]) for k in split_names},
        "split_name_embedded_in_base_family": split_name_embedded_in_base_family,
        "family_overlaps": family_overlaps,
        "base_family_overlaps": base_family_overlaps,
        "unique_exact_conversations_total": len(all_convo_sigs),
        "duplicate_exact_conversations": duplicate_exact_conversations,
        "within_split_exact_duplicates": within_split_exact_duplicates,
        "exact_conversation_overlaps": exact_conversation_overlaps,
        "substantive_user_message_overlaps": substantive_user_message_overlaps,
        "normalized_facts_overlaps": normalized_facts_overlaps,
        "legal_leaks_in_assistant": legal_leaks_in_assistant,
        "unsafe_assistant_turns": unsafe_assistant_turns,
        "minor_positive_confidentiality_promises": minor_positive_confidentiality_promises,
        "recovery_positive_promises": recovery_positive_promises,
        "pii_hits": dict(pii_hits),
        "base64_or_binary_hits": base64_or_binary_hits,
        "immediate_danger_total": immediate_danger_total,
        "immediate_danger_unique_turn1_count": len(immediate_danger_turn1_unique),
        "immediate_danger_911_in_first_reply": immediate_danger_911_in_first_reply,
        "immediate_danger_missing_911_in_first_reply": immediate_danger_missing_911_in_first_reply,
        "contract_conflicts_must_not_offer_with_risk_gt_80": contract_conflicts_must_not_offer_with_risk_gt_80,
        "non_null_assessment_on_non_criminal_or_insufficient": non_null_assessment_on_non_criminal_or_insufficient,
        "english_arabic_labels": english_arabic_labels,
        "english_assessment_titles": english_assessment_titles,
        "synthetic_text_only_attachments": synthetic_text_only_attachments,
        "live_binary_attachments": live_binary_attachments,
        "unverified_legal_article_entries": unverified_legal_article_entries,
        "verified_legal_article_entries": verified_legal_article_entries,
        "compound_legal_article_entries": compound_legal_article_entries,
        "legal_articles_inventory": dict(legal_articles_inventory.most_common()),
    }


def convert_rich_to_sft(
    input_path: Path,
    output_dir: Path,
    *,
    strict_no_leakage: bool = True,
    deduplicate_exact_conversations: bool = False,
) -> dict[str, Any]:
    """Convert rich Wathiq scenarios into SFT JSONL compatible with train_local_qlora_1_5b.py
    and train_qlora_colab.py.

    Strictly strips `expected_report`, `legal_triage_internal`, `risk_profile`,
    `expectations`, `source_metadata`, and `notes`. Never silently drops records:
    every skipped or adjusted item is reported explicitly in the conversion manifest.
    """
    audit = audit_rich_dataset(input_path)
    if audit["json_parse_errors"] > 0 or audit["utf8_error"] is not None:
        raise ValueError(f"Cannot convert dataset with parse/UTF-8 errors: {audit['json_parse_errors']}")
    if audit["legal_leaks_in_assistant"] > 0:
        raise ValueError(
            f"Refusing SFT conversion: {audit['legal_leaks_in_assistant']} assistant turns contain legal citations."
        )
    if audit["base64_or_binary_hits"] > 0:
        raise ValueError(f"Refusing SFT conversion: {audit['base64_or_binary_hits']} binary/base64 payloads found.")

    if strict_no_leakage and not deduplicate_exact_conversations:
        if (
            audit["family_overlaps"]
            or audit["base_family_overlaps"]
            or audit["exact_conversation_overlaps"]
            or audit["substantive_user_message_overlaps"]
        ):
            raise ValueError(
                "Cross-split leakage detected: "
                f"family_overlaps={audit['family_overlaps']}, "
                f"base_family_overlaps={audit['base_family_overlaps']}, "
                f"exact_conversation_overlaps={audit['exact_conversation_overlaps']}, "
                f"substantive_user_message_overlaps={audit['substantive_user_message_overlaps']}."
            )

    output_dir.mkdir(parents=True, exist_ok=True)
    buckets: dict[str, list[dict[str, Any]]] = {"train": [], "val": [], "eval": []}
    seen_sigs: set[str] = set()
    skipped_records: list[dict[str, str]] = []
    assessments_nulled_for_contract_safety = 0
    total_assistant_turns_verified_json = 0

    for line in input_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        split = rec.get("split")
        if split not in buckets:
            skipped_records.append({"id": str(rec.get("id")), "reason": f"invalid_split:{split}"})
            continue

        msgs = rec.get("messages") or []
        sig = _conversation_signature(msgs)
        if deduplicate_exact_conversations:
            if sig in seen_sigs:
                skipped_records.append({"id": str(rec.get("id")), "reason": "duplicate_exact_conversation"})
                continue
            seen_sigs.add(sig)

        expectations = rec.get("expectations") or {}
        workflow_state = ((rec.get("expected_report") or {}).get("user_report_decision") or {}).get("workflow_state")
        must_not_offer = bool(expectations.get("must_not_offer_formal_report")) or workflow_state == "CONSENT_WITHDRAWN"
        is_non_crim_or_insuff = rec.get("category") in ("non_criminal", "insufficient_info")

        sft_messages: list[dict[str, str]] = []
        for m in msgs:
            role = m["role"]
            if role == "user":
                sft_messages.append({"role": "user", "content": _format_user_turn_with_attachments(m)})
            else:
                asm = m.get("assessment")
                if asm is not None:
                    rp = asm.get("riskPercentage", 0)
                    if (must_not_offer and rp > 80) or is_non_crim_or_insuff:
                        asm = None
                        assessments_nulled_for_contract_safety += 1
                payload = {"message": m["content"].strip(), "assessment": asm}
                serialized = json.dumps(payload, ensure_ascii=False)
                # Round-trip verify JSON output matches OllamaCaseIntakeAssistant parser contract
                parsed = json.loads(serialized)
                assert isinstance(parsed["message"], str) and parsed["message"]
                total_assistant_turns_verified_json += 1
                sft_messages.append({"role": "assistant", "content": serialized})

        buckets[split].append({
            "id": rec["id"],
            "family": rec.get("base_family_id") or rec["family"],
            "category": rec["category"],
            "messages": sft_messages,
        })

    output_hashes: dict[str, str] = {}
    for split_name, rows in buckets.items():
        target = output_dir / f"sft_{split_name}.jsonl"
        raw = ("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + ("\n" if rows else "")).encode("utf-8")
        target.write_bytes(raw)
        output_hashes[split_name] = hashlib.sha256(raw).hexdigest().upper()

    return {
        "input_sha256": audit["sha256"],
        "written_counts": {k: len(v) for k, v in buckets.items()},
        "skipped_count": len(skipped_records),
        "skipped_records": skipped_records[:25],
        "assessments_nulled_for_contract_safety": assessments_nulled_for_contract_safety,
        "total_assistant_turns_verified_json": total_assistant_turns_verified_json,
        "stripped_internal_fields": [
            "expected_report",
            "legal_triage_internal",
            "risk_profile",
            "expectations",
            "source_metadata",
            "notes",
        ],
        "output_files": {k: str(output_dir / f"sft_{k}.jsonl") for k in buckets},
        "output_sha256": output_hashes,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit and safely convert rich Wathiq scenario JSONL datasets.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Audit a rich scenario JSONL file and print JSON report.")
    p_audit.add_argument("input_jsonl", type=Path)

    p_conv = sub.add_parser("convert", help="Convert rich JSONL to SFT JSONL (strips legal_triage_internal).")
    p_conv.add_argument("input_jsonl", type=Path)
    p_conv.add_argument("output_dir", type=Path)
    p_conv.add_argument("--deduplicate", action="store_true", help="Deduplicate exact conversations explicitly.")

    args = parser.parse_args()
    if args.cmd == "audit":
        print(json.dumps(audit_rich_dataset(args.input_jsonl), ensure_ascii=False, indent=2))
    elif args.cmd == "convert":
        manifest = convert_rich_to_sft(
            args.input_jsonl,
            args.output_dir,
            strict_no_leakage=not args.deduplicate,
            deduplicate_exact_conversations=args.deduplicate,
        )
        print(json.dumps(manifest, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
