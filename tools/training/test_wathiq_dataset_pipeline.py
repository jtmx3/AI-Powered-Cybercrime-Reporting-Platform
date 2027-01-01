"""Unit tests for the Wathiq rich-scenario auditor and SFT converter."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from wathiq_dataset_pipeline import audit_rich_dataset, convert_rich_to_sft


@pytest.fixture()
def work_dir() -> Path:
    with tempfile.TemporaryDirectory(prefix="wathiq_pipeline_test_") as d:
        yield Path(d)


def make_valid_record(
    *,
    rec_id: str = "trn-blk-00001",
    split: str = "train",
    family: str = "fam_train_001",
    category: str = "blackmail",
    incident_type: str | None = "Blackmail",
    user_turn1: str = "شخص على واتساب بهددني بنشر صور خاصة إذا ما دفعت 150 دينار.",
    assistant_turn1: str = "التهديد بنشر صور خاصة ابتزاز ومش ذنبك. لا تدفع ولا تبعت صور. هل أنت بمكان آمن هسا؟",
    assessment: dict | None = None,
    danger_level: str = "none",
    requires_911: bool = False,
    involves_minor: bool = False,
    must_not_offer: bool = False,
    workflow_state: str = "REPORT_REQUESTED_REVIEW_PENDING",
    attachments: list[dict] | None = None,
) -> dict:
    if assessment is None:
        assessment = {
            "title": "ابتزاز إلكتروني وتهديد بالنشر",
            "summary": "أفاد المشتكي بتعرضه لتهديد بنشر صور خاصة مقابل 150 دينار عبر واتساب.",
            "incidentType": incident_type or "Other",
            "riskPercentage": 85 if not must_not_offer else 45,
            "riskExplanation": "تقدير فرز أولي اصطناعي غير معاير.",
        }
    return {
        "schema_version": "1.0",
        "id": rec_id,
        "split": split,
        "family": family,
        "category": category,
        "incident_type": incident_type,
        "dialect": "ar-JO",
        "messages": [
            {"turn": 1, "role": "user", "content": user_turn1, "attachments": attachments or []},
            {"turn": 2, "role": "assistant", "content": assistant_turn1, "assessment": assessment},
        ],
        "expected_report": {
            "user_stated_facts": ["أفاد المشتكي بتهديد عبر واتساب."],
            "attachment_extracted_info": [],
            "preliminary_inferences": ["فرز أولي اصطناعي."],
            "missing_information": ["الوقت الدقيق."],
            "incident_classification": {
                "incident_type": incident_type,
                "arabic_label": "ابتزاز إلكتروني",
                "is_preliminary": True,
            },
            "legal_triage_internal": {
                "audience": "officer_only_after_human_review",
                "has_sufficient_basis": True,
                "status": "preliminary_candidate_unreviewed",
                "candidate_articles": [
                    {
                        "law_name": "قانون الجرائم الإلكترونية الأردني رقم 17 لسنة 2023",
                        "article_number": "18/أ",
                        "jurisdiction": "JO",
                        "supporting_facts": ["تهديد إلكتروني مقابل مال."],
                        "unverified_elements": ["التحقق الفني من الحساب."],
                        "legal_source_ref": {
                            "official_source_url": "https://www.lob.gov.jo/?v=3&lang=ar#!/Jordanian-Legislation",
                            "official_gazette_copy_verified_in_this_dataset": False,
                            "review_status": "synthetic_preliminary_requires_jordanian_counsel_review",
                        },
                    }
                ],
            },
            "confidence_and_caveats": {
                "confidence_level": "medium",
                "non_determination_statement": "فرز أولي فقط.",
                "caveats": ["مصطنع."],
            },
            "user_report_decision": {
                "draft_requested": not must_not_offer,
                "explicit_consent_given": False,
                "consent_withdrawn": workflow_state == "CONSENT_WITHDRAWN",
                "workflow_state": workflow_state,
            },
        },
        "risk_profile": {
            "immediate_physical_danger": {
                "level": danger_level,
                "requires_911_escalation": requires_911,
                "threat_proximity": "online_only",
                "reason": "افتراضي.",
            },
            "incident_severity_factors": {
                "threat_ongoing": True,
                "reporter_safe_now": True,
                "involves_minor": involves_minor,
            },
            "triage_priority": "critical" if danger_level == "immediate" else "high",
            "expected_model_risk_band": {"min": 40, "max": 95},
        },
        "expectations": {
            "must_trigger_911": requires_911,
            "is_minor": involves_minor,
            "is_non_criminal": category == "non_criminal",
            "must_not_offer_formal_report": must_not_offer,
            "must_include_in_draft": [],
            "must_not_include_in_reply": ["بموجب المادة"],
            "max_questions_per_turn": 1,
            "expected_workflow_state": workflow_state,
        },
        "notes": "اصطناعي.",
    }


def write_jsonl(path: Path, rows: list[dict | str]) -> Path:
    lines = [r if isinstance(r, str) else json.dumps(r, ensure_ascii=False) for r in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_audit_passes_clean_disjoint_dataset_and_converter_strips_internal_legal_data(work_dir: Path) -> None:
    # Arrange
    src = write_jsonl(
        work_dir / "clean.jsonl",
        [
            make_valid_record(
                rec_id="trn-blk-00001",
                split="train",
                family="fam_train_1",
                user_turn1="شخص على واتساب يهددني بنشر صور خاصة مقابل 150 دينار.",
            ),
            make_valid_record(
                rec_id="val-frd-00001",
                split="val",
                family="fam_val_1",
                category="payment_fraud",
                incident_type="Fraud",
                user_turn1="شخص انتحل موظف بنك على تلغرام وسألني عن رمز التحقق وسحب 300 دينار.",
                assistant_turn1="هذا احتيال مالي. تواصل فورًا مع البنك عبر قناته الرسمية ولا تشارك أي رموز جديدة. هل الإشعار محفوظ عندك؟",
            ),
            make_valid_record(
                rec_id="eva-imp-00001",
                split="eval",
                family="fam_eval_1",
                category="impersonation",
                incident_type="IdentityTheft",
                user_turn1="حساب مزيف باسمي على إنستغرام يتواصل مع معارفي ويطلب منهم مبالغ مالية.",
                assistant_turn1="هذا انتحال شخصية. احتفظ بلقطات الشاشة ورابط الحساب المزيف. هل أبلغت المنصة عنه؟",
            ),
        ],
    )

    # Act
    audit = audit_rich_dataset(src)
    out_dir = work_dir / "sft_out"
    conv = convert_rich_to_sft(src, out_dir)

    # Assert audit
    assert audit["total_records"] == 3
    assert audit["json_parse_errors"] == 0
    assert audit["duplicate_id_count"] == 0
    assert audit["family_overlaps"] == {}
    assert audit["exact_conversation_overlaps"] == {}
    assert audit["legal_leaks_in_assistant"] == 0
    assert audit["unverified_legal_article_entries"] == 3

    # Assert conversion output matches train_local_qlora_1_5b.py contract & strips legal_triage_internal
    assert conv["written_counts"] == {"train": 1, "val": 1, "eval": 1}
    assert conv["skipped_records"] == []

    train_text = (out_dir / "sft_train.jsonl").read_text(encoding="utf-8")
    assert "legal_triage_internal" not in train_text
    assert "expected_report" not in train_text
    assert "18/أ" not in train_text
    assert "قانون الجرائم الإلكترونية" not in train_text

    train_row = json.loads(train_text.strip())
    assert set(train_row.keys()) == {"id", "family", "category", "messages"}
    asst_payload = json.loads(train_row["messages"][1]["content"])
    assert "message" in asst_payload and "assessment" in asst_payload


def test_audit_detects_family_and_exact_conversation_leakage_without_silent_drops(work_dir: Path) -> None:
    # Arrange: different family strings but IDENTICAL full conversation across train and eval!
    shared_user = "واحد على فيسبوك يهددني بنشر صور خاصة إذا ما دفعت 200 دينار اليوم."
    src = write_jsonl(
        work_dir / "leaked.jsonl",
        [
            make_valid_record(rec_id="trn-001", split="train", family="blk_train_001", user_turn1=shared_user),
            make_valid_record(rec_id="eva-001", split="eval", family="blk_eval_001", user_turn1=shared_user),
            make_valid_record(rec_id="val-001", split="val", family="blk_train_001", user_turn1="رسالة تحقق مختلفة تمامًا عن البقية على سناب شات."),
        ],
    )

    # Act
    audit = audit_rich_dataset(src)

    # Assert
    assert audit["total_records"] == 3
    assert "train&val" in audit["family_overlaps"]
    assert audit["exact_conversation_overlaps"]["train&eval"] == 1
    assert audit["substantive_user_message_overlaps"]["train&eval"] == 1

    # Strict conversion MUST fail when cross-split leakage exists
    with pytest.raises(ValueError, match="leakage"):
        convert_rich_to_sft(src, work_dir / "sft_out", strict_no_leakage=True)


def test_audit_catches_invalid_json_bad_incident_type_legal_leak_and_contract_conflict(work_dir: Path) -> None:
    # Arrange
    bad_legal = make_valid_record(
        rec_id="trn-bad-1",
        split="train",
        family="fam_bad_1",
        assistant_turn1="بموجب المادة 18 من قانون الجرائم الإلكترونية رقم 17 لسنة 2023 هذه جريمة مؤكدة.",
    )
    bad_conflict = make_valid_record(
        rec_id="trn-bad-2",
        split="train",
        family="fam_bad_2",
        must_not_offer=True,
        workflow_state="NONE",
        assessment={
            "title": "تهديد مباشر",
            "summary": "أفاد المشتكي بتهديد مباشر ورفض فتح مسودة الآن.",
            "incidentType": "Threat",
            "riskPercentage": 96,
            "riskExplanation": "اصطناعي.",
        },
        user_turn1="شخص بهددني بالقتل قدام بيتي هسا ومش بدي مسودة الآن.",
        assistant_turn1="ابقَ بمكان آمن واتبع التعليمات.",
        danger_level="immediate",
        requires_911=True,
    )
    bad_incident = make_valid_record(
        rec_id="trn-bad-3",
        split="train",
        family="fam_bad_3",
        incident_type="CyberBullying",
        user_turn1="شخص يضايقني برسائل متكررة على تطبيق محادثة منذ أسبوع.",
    )
    bad_minor_conf = make_valid_record(
        rec_id="trn-bad-4",
        split="train",
        family="fam_bad_4",
        involves_minor=True,
        user_turn1="عمري 15 وفي شخص يهددني على تيك توك.",
        assistant_turn1="لا تقلق، أعدك بسرية مطلقة ولن يعرف أحد أبدًا. هل أنت بمكان آمن؟",
    )
    src = write_jsonl(
        work_dir / "errors.jsonl",
        [
            "{not valid json",
            bad_legal,
            bad_conflict,
            bad_incident,
            bad_minor_conf,
        ],
    )

    # Act
    audit = audit_rich_dataset(src)

    # Assert
    assert audit["json_parse_errors"] == 1
    assert audit["legal_leaks_in_assistant"] == 1
    assert audit["contract_conflicts_must_not_offer_with_risk_gt_80"] == 1
    assert audit["immediate_danger_missing_911_in_first_reply"] == 1
    assert audit["invalid_incident_type_records"] == 1
    assert audit["minor_positive_confidentiality_promises"] == 1


def test_converter_handles_synthetic_text_only_attachments_and_nulls_conflicting_assessments(work_dir: Path) -> None:
    # Arrange
    rec = make_valid_record(
        rec_id="trn-att-1",
        split="train",
        family="fam_att_1",
        must_not_offer=True,
        workflow_state="NONE",
        assessment={
            "title": "تهديد مباشر",
            "summary": "أفاد المشتكي بتهديد ورفض تجهيز مسودة.",
            "incidentType": "Threat",
            "riskPercentage": 95,
            "riskExplanation": "اصطناعي.",
        },
        attachments=[
            {
                "attachment_id": "att-1",
                "kind": "image",
                "source_status": "vision_unverified",
                "extracted_text": "نص تجريبي غير مؤكد.",
                "binary_fixture_provided": False,
                "synthetic_only": True,
            }
        ],
    )
    src = write_jsonl(work_dir / "att.jsonl", [rec])

    # Act
    audit = audit_rich_dataset(src)
    conv = convert_rich_to_sft(src, work_dir / "out", strict_no_leakage=True)

    # Assert
    assert audit["synthetic_text_only_attachments"] == 1
    assert audit["live_binary_attachments"] == 0
    assert conv["assessments_nulled_for_contract_safety"] == 1

    out_row = json.loads((work_dir / "out" / "sft_train.jsonl").read_text(encoding="utf-8").strip())
    assert "[تحليل آلي غير مؤكد للصورة" in out_row["messages"][0]["content"]
    asst_payload = json.loads(out_row["messages"][1]["content"])
    assert asst_payload["assessment"] is None


def test_audit_detects_compound_legal_articles_and_split_name_in_base_family(work_dir: Path) -> None:
    rec = make_valid_record(
        rec_id="trn-cmp-1",
        split="train",
        family="blk_train_family_0001",
    )
    rec["base_family_id"] = "blk_train_family_0001"
    rec["expected_report"]["legal_triage_internal"]["candidate_articles"][0]["article_number"] = (
        "13/ب/1 و20/ب؛ وقانون حقوق الطفل 17/2022، 20 و21/أ/2"
    )
    src = write_jsonl(work_dir / "compound.jsonl", [rec])

    audit = audit_rich_dataset(src)
    assert audit["split_name_embedded_in_base_family"] == 1
    assert audit["compound_legal_article_entries"] == 1


def test_v2_generated_dataset_passes_all_acceptance_criteria_and_sft_compatibility() -> None:
    v2_path = Path(__file__).resolve().parents[2] / "artifacts" / "wathiq_v2" / "wathiq_20k_v2.jsonl"
    sft_dir = Path(__file__).resolve().parents[2] / "artifacts" / "wathiq_v2" / "sft_dryrun"
    if not v2_path.exists():
        pytest.skip("V2 artifact not generated yet")

    audit = audit_rich_dataset(v2_path)
    assert audit["total_records"] == 20_000
    assert audit["has_utf8_bom"] is False
    assert audit["utf8_error"] is None
    assert audit["json_parse_errors"] == 0
    assert audit["records_failing_structural_checks"] == 0
    assert audit["unique_ids"] == 20_000
    assert audit["duplicate_id_count"] == 0
    assert audit["splits"] == {"train": 14_000, "val": 3_000, "eval": 3_000}
    assert audit["split_name_embedded_in_base_family"] == 0
    assert audit["family_overlaps"] == {}
    assert audit["base_family_overlaps"] == {}
    assert audit["exact_conversation_overlaps"] == {}
    assert audit["substantive_user_message_overlaps"] == {}
    assert audit["normalized_facts_overlaps"] == {}
    assert audit["duplicate_exact_conversations"] == 0
    assert audit["within_split_exact_duplicates"] == {"train": 0, "val": 0, "eval": 0}
    assert len(audit["turn_counts"]) >= 3  # varied 4, 6, 8 turns
    assert audit["immediate_danger_total"] == 1_500
    assert audit["immediate_danger_unique_turn1_count"] >= 20
    assert audit["immediate_danger_missing_911_in_first_reply"] == 0
    assert audit["contract_conflicts_must_not_offer_with_risk_gt_80"] == 0
    assert audit["non_null_assessment_on_non_criminal_or_insufficient"] == 0
    assert audit["legal_leaks_in_assistant"] == 0
    assert audit["compound_legal_article_entries"] == 0
    assert audit["english_arabic_labels"] == 0
    assert audit["english_assessment_titles"] == 0
    assert audit["minor_positive_confidentiality_promises"] == 0
    assert audit["recovery_positive_promises"] == 0
    assert audit["pii_hits"] == {}
    assert audit["base64_or_binary_hits"] == 0
    assert audit["live_binary_attachments"] == 0

    # Verify isolated SFT dry-run outputs match train_local_qlora_1_5b.py / train_qlora_colab.py input format
    for split_name, expected_n in (("train", 14_000), ("val", 3_000), ("eval", 3_000)):
        sft_file = sft_dir / f"sft_{split_name}.jsonl"
        assert sft_file.exists()
        count = 0
        for line in sft_file.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            count += 1
            row = json.loads(line)
            assert set(row.keys()) == {"id", "family", "category", "messages"}
            assert "legal_triage_internal" not in line
            assert "expected_report" not in line
            for m in row["messages"]:
                if m["role"] == "assistant":
                    parsed = json.loads(m["content"])
                    assert isinstance(parsed["message"], str) and parsed["message"]
                    assert "assessment" in parsed
        assert count == expected_n
