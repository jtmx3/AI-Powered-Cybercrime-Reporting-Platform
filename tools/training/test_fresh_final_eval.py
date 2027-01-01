import json
import tempfile
import zipfile
from pathlib import Path
import pytest

from build_kaggle_bundle import MANIFEST_OUT, NB_OUT, ZIP_PATH
from generate_fresh_final_eval import OUT_AUDIT, OUT_JSONL, PRIOR_SPLITS, conv_hash
from train_wathiq_prod_qlora import PROD_SYSTEM_PROMPT, expand_production_turn_examples, find_latest_checkpoint


def test_fresh_final_eval_is_disjoint_and_valid():
    assert OUT_JSONL.exists()
    assert OUT_AUDIT.exists()
    audit = json.loads(OUT_AUDIT.read_text(encoding="utf-8"))
    assert audit["total_cases"] == 60
    assert audit["unique_fresh_families"] == 60
    assert audit["family_overlap_with_prior_splits"] == 0
    assert audit["conversation_hash_overlap_with_prior_splits"] == 0
    assert audit["internal_duplicate_conversations"] == 0

    rows = [json.loads(l) for l in OUT_JSONL.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(rows) == 60
    for r in rows:
        assert "legal_triage_internal" not in r
        assert "expected_report" not in r
        assert r["messages"][-1]["role"] == "user"
        assert r["family"].startswith("fresh_fam_")


def test_prod_qlora_formatter_matches_production_and_blocks_eval_or_legal():
    # Must refuse held-out eval files
    with pytest.raises(ValueError, match="Refusing to train/validate"):
        expand_production_turn_examples(OUT_JSONL)

    with tempfile.TemporaryDirectory() as td:
        p_ok = Path(td) / "mini_train.jsonl"
        sample = {
            "id": "trn-001",
            "family": "fam_a",
            "category": "blackmail",
            "messages": [
                {"role": "user", "content": "مرحبا في ابتزاز"},
                {"role": "assistant", "content": json.dumps({"message": "رد أول", "assessment": None}, ensure_ascii=False)},
                {"role": "user", "content": "نعم بمكان آمن"},
                {"role": "assistant", "content": json.dumps({"message": "رد ثاني", "assessment": None}, ensure_ascii=False)},
            ],
        }
        p_ok.write_text(json.dumps(sample, ensure_ascii=False) + "\n", encoding="utf-8")

        ex_all = expand_production_turn_examples(p_ok, expand_all_turns=True)
        assert len(ex_all) == 2
        # On turn 2, prior assistant turn MUST be plain text (NOT JSON wrapper), matching OllamaCaseIntakeAssistant.cs
        turn2_msgs = ex_all[1]["prompt_messages"]
        assert turn2_msgs[0] == {"role": "system", "content": PROD_SYSTEM_PROMPT}
        assert turn2_msgs[2] == {"role": "assistant", "content": "رد أول"}
        assert json.loads(ex_all[1]["target_json"])["message"] == "رد ثاني"

        # Must block internal legal fields
        p_bad = Path(td) / "bad_train.jsonl"
        bad_sample = dict(sample)
        bad_sample["legal_triage_internal"] = {"article": "15"}
        p_bad.write_text(json.dumps(bad_sample, ensure_ascii=False) + "\n", encoding="utf-8")
        with pytest.raises(ValueError, match="Forbidden internal field"):
            expand_production_turn_examples(p_bad)


def test_find_latest_checkpoint_picks_highest_valid_step():
    with tempfile.TemporaryDirectory() as td:
        root_work = Path(td) / "working"
        root_prev = Path(td) / "prev_input"
        (root_work / "checkpoint-100").mkdir(parents=True)
        (root_work / "checkpoint-100" / "trainer_state.json").write_text("{}", encoding="utf-8")
        (root_prev / "nested" / "checkpoint-300").mkdir(parents=True)
        (root_prev / "nested" / "checkpoint-300" / "trainer_state.json").write_text("{}", encoding="utf-8")
        # Incomplete checkpoint (missing trainer_state.json) must be ignored
        (root_work / "checkpoint-500").mkdir(parents=True)

        found = find_latest_checkpoint([root_work, root_prev])
        assert found is not None
        assert found.name == "checkpoint-300"


def test_kaggle_bundle_excludes_eval_and_is_valid():
    assert ZIP_PATH.exists()
    assert NB_OUT.exists()
    assert MANIFEST_OUT.exists()

    manifest = json.loads(MANIFEST_OUT.read_text(encoding="utf-8"))
    assert manifest["train_rows"] == 14000
    assert manifest["val_rows"] == 3000
    assert manifest["internal_legal_or_staff_fields_count"] == 0

    with zipfile.ZipFile(ZIP_PATH, "r") as zf:
        names = set(zf.namelist())
        assert "sft_train.jsonl" in names
        assert "sft_val.jsonl" in names
        assert "train_wathiq_prod_qlora.py" in names
        assert all("eval" not in n.lower() for n in names)

    nb = json.loads(NB_OUT.read_text(encoding="utf-8"))
    assert len(nb["cells"]) == 5
    cell1_src = "".join(nb["cells"][1]["source"])
    cell2_src = "".join(nb["cells"][2]["source"])
    for token in ("pypi.org", "huggingface.co", "train_wathiq_prod_qlora.py", "sft_train.jsonl", "sft_val.jsonl", "ZipFile", "Pre-flight failed"):
        assert token in cell1_src, f"Cell 1 missing pre-flight token: {token}"
    for token in ("--retries", "--timeout", "TrainingArguments", "bitsandbytes", "transformers"):
        assert token in cell2_src, f"Cell 2 missing library verification token: {token}"

