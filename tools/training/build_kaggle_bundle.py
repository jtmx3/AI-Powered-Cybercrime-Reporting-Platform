"""
Builds the single clean upload bundle for FREE Kaggle GPU training:
  artifacts/wathiq_v2/kaggle_bundle/
    ├── wathiq_v3_kaggle_dataset.zip   (upload once to Kaggle -> Datasets -> New Dataset)
    ├── Wathiq_V3_Free_GPU_QLoRA.ipynb (import into Kaggle -> Code -> New Notebook)
    └── bundle_manifest.json           (SHA-256 + contents + leak-free verification)

Strictly excludes sft_eval.jsonl and fresh_final_eval.jsonl.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import zipfile
from pathlib import Path

ROOT = Path(r"C:\Users\abdul\ACCP-run-be27f72-20261223-232201")
SFT_DIR = ROOT / "artifacts" / "wathiq_v2" / "sft_dryrun"
TRAIN_SRC = SFT_DIR / "sft_train.jsonl"
VAL_SRC = SFT_DIR / "sft_val.jsonl"
SCRIPT_SRC = ROOT / "tools" / "training" / "train_wathiq_prod_qlora.py"
NOTEBOOK_SRC = ROOT / "tools" / "training" / "Wathiq_V3_Free_GPU_QLoRA.ipynb"

OUT_DIR = ROOT / "artifacts" / "wathiq_v2" / "kaggle_bundle"
ZIP_PATH = OUT_DIR / "wathiq_v3_kaggle_dataset.zip"
NB_OUT = OUT_DIR / "Wathiq_V3_Free_GPU_QLoRA.ipynb"
MANIFEST_OUT = OUT_DIR / "bundle_manifest.json"

README_TEXT = """Wathiq V3 Free Kaggle GPU Training Dataset Bundle
=================================================
Included files:
  - sft_train.jsonl (14,000 synthetic Jordanian Arabic intake conversations)
  - sft_val.jsonl   (3,000 synthetic validation conversations)
  - train_wathiq_prod_qlora.py (production-faithful QLoRA trainer with DDP & auto-resume)

Strictly excluded (kept locally for one-time held-out evaluation):
  - sft_eval.jsonl
  - fresh_final_eval.jsonl
  - legal_triage_internal / expected_report / real user data

How to use on Kaggle (100% Free GPU):
  1. Upload wathiq_v3_kaggle_dataset.zip under Kaggle -> Datasets -> New Dataset (Private).
  2. Import Wathiq_V3_Free_GPU_QLoRA.ipynb under Kaggle -> Code -> New Notebook -> File -> Import Notebook.
  3. Attach the dataset via Add Input, select Accelerator -> GPU T4 x2 (Free), enable Internet, and Save & Run All.
  4. If training stops at the 10.5h time guard, attach the Notebook's previous Version Output as Input and run again (auto-resumes!).
  5. Download accp-wathiq-v3-4b-q4_K_M.gguf + training_summary.json back to your PC for one-time evaluation on fresh_final_eval.jsonl.
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def verify_clean_jsonl(path: Path) -> int:
    count = 0
    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, 1):
            if not raw.strip():
                continue
            obj = json.loads(raw)
            if "legal_triage_internal" in obj or "expected_report" in obj:
                raise ValueError(f"Forbidden internal field in {path}:{line_no}")
            count += 1
    return count


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for p in (TRAIN_SRC, VAL_SRC, SCRIPT_SRC, NOTEBOOK_SRC):
        if not p.exists():
            raise FileNotFoundError(f"Required source file missing: {p}")

    train_rows = verify_clean_jsonl(TRAIN_SRC)
    val_rows = verify_clean_jsonl(VAL_SRC)

    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.write(TRAIN_SRC, arcname="sft_train.jsonl")
        zf.write(VAL_SRC, arcname="sft_val.jsonl")
        zf.write(SCRIPT_SRC, arcname="train_wathiq_prod_qlora.py")
        zf.writestr("README_KAGGLE.txt", README_TEXT.encode("utf-8"))

    shutil.copy2(NOTEBOOK_SRC, NB_OUT)

    # Verify zip contents strictly exclude any eval file
    with zipfile.ZipFile(ZIP_PATH, "r") as zf:
        members = zf.namelist()
        for m in members:
            if "eval" in m.lower():
                raise ValueError(f"Eval file leaked into Kaggle zip: {m}")

    manifest = {
        "bundle_dir": str(OUT_DIR),
        "dataset_zip": str(ZIP_PATH),
        "dataset_zip_bytes": ZIP_PATH.stat().st_size,
        "dataset_zip_mb": round(ZIP_PATH.stat().st_size / (1024 * 1024), 2),
        "dataset_zip_sha256": sha256_file(ZIP_PATH),
        "zip_members": members,
        "train_rows": train_rows,
        "val_rows": val_rows,
        "notebook_file": str(NB_OUT),
        "notebook_sha256": sha256_file(NB_OUT),
        "eval_files_excluded": ["sft_eval.jsonl", "fresh_final_eval.jsonl"],
        "internal_legal_or_staff_fields_count": 0,
    }
    MANIFEST_OUT.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
