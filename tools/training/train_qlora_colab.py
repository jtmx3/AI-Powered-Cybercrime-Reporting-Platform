"""
Reproducible QLoRA fine-tuning script for ACCP / Wathiq Jordanian intake assistant.
Intended for a FREE 16GB GPU environment (e.g., Google Colab Free T4 or Kaggle T4/P100)
because local GTX 1650 (4GB VRAM, ~3.0GB free under Windows WDDM) cannot fit 4B QLoRA
without CUDA OOM.

Constraints:
- Uses strictly synthetic JSONL data (tools/training/synthetic_train.jsonl).
- NEVER include real reporter transcripts, PII, or intimate images.
- Outputs a LoRA adapter that can be merged and converted to GGUF for local Ollama.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


SYSTEM_PROMPT = (
    "أنت مساعد استقبال وتوثيق وقائع في منصة «وَثيق» لتوثيق الجرائم السيبرانية. "
    "تحدث باللهجة الأردنية البيضاء المهنية، اسأل سؤال متابعة واحداً فقط، لا تكرر سؤالاً أُجيب عنه، "
    "لا تطلب كلمات مرور أو صور حميمية، ولا تدّعِ إرسال بلاغ رسمي قبل موافقة صريحة. "
    "أعد JSON فقط بالشكل: {\"message\":\"...\",\"assessment\":null}"
)


def load_jsonl(path: Path) -> list[dict]:
    records = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description="Train a synthetic-only QLoRA adapter for Wathiq.")
    parser.add_argument("--base-model", default="Qwen/Qwen3-4B", help="Hugging Face base weights ID (NOT GGUF).")
    parser.add_argument("--train-file", default="tools/training/synthetic_train.jsonl")
    parser.add_argument("--output-dir", default="artifacts/wathiq-qlora-adapter")
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--max-seq-len", type=int, default=768)
    args = parser.parse_args()

    import torch
    from datasets import Dataset
    from peft import LoraConfig
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from trl import SFTConfig, SFTTrainer

    if not torch.cuda.is_available():
        raise RuntimeError("CUDA GPU is required for QLoRA training.")

    vram_gb = torch.cuda.get_device_properties(0).total_memory / (1024**3)
    if vram_gb < 10.0:
        raise RuntimeError(
            f"Detected {vram_gb:.2f} GB VRAM. 4B QLoRA requires >=12GB VRAM (e.g., free Colab/Kaggle T4 16GB). "
            "Aborting to prevent CUDA OOM on 4GB local GPU."
        )

    raw_items = load_jsonl(Path(args.train_file))
    tokenizer = AutoTokenizer.from_pretrained(args.base_model, trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    formatted = []
    for item in raw_items:
        msgs = [{"role": "system", "content": SYSTEM_PROMPT}] + item["messages"]
        text = tokenizer.apply_chat_template(msgs, tokenize=False, add_generation_prompt=False)
        formatted.append({"text": text})

    dataset = Dataset.from_list(formatted)
    bnb_config = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16,
    )

    model = AutoModelForCausalLM.from_pretrained(
        args.base_model,
        quantization_config=bnb_config,
        device_map="auto",
        trust_remote_code=True,
    )

    lora_config = LoraConfig(
        r=8,
        lora_alpha=16,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
    )

    sft_config = SFTConfig(
        output_dir=args.output_dir,
        num_train_epochs=args.epochs,
        per_device_train_batch_size=1,
        gradient_accumulation_steps=4,
        learning_rate=2e-4,
        logging_steps=1,
        save_strategy="epoch",
        fp16=not torch.cuda.is_bf16_supported(),
        bf16=torch.cuda.is_bf16_supported(),
        max_length=args.max_seq_len,
        gradient_checkpointing=True,
        optim="paged_adamw_8bit",
        report_to="none",
    )

    trainer = SFTTrainer(
        model=model,
        processing_class=tokenizer,
        train_dataset=dataset,
        peft_config=lora_config,
        args=sft_config,
    )
    trainer.train()
    trainer.save_model(args.output_dir)
    tokenizer.save_pretrained(args.output_dir)
    print(f"Saved QLoRA adapter to {args.output_dir}")


if __name__ == "__main__":
    main()
