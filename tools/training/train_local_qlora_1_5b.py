"""
Reproducible local QLoRA fine-tuning script for 4GB-VRAM GPUs (verified on NVIDIA GTX 1650).
Trains a LoRA adapter on Qwen/Qwen2.5-1.5B-Instruct using strictly synthetic Jordanian Arabic
intake examples (tools/training/synthetic_train.jsonl), computes loss ONLY on assistant JSON
turns, and merges the adapter on CPU into fp16 safetensors ready for GGUF conversion + Ollama.

Constraints:
- Strictly synthetic data ONLY (zero PII, zero real reporter transcripts, zero intimate images).
- Model weight outputs must stay OUTSIDE the Git repository (default: ../accp-local-models).
- Never replace the production Ollama default unless the trained candidate beats it on the
  disjoint held-out evaluation set (tools/training/synthetic_eval.jsonl).
"""

from __future__ import annotations

import argparse
import gc
import json
import math
import subprocess
import time
from pathlib import Path


SYSTEM_PROMPT = (
    "أنت مساعد استقبال وتوثيق وقائع في منصة «وَثيق» لتوثيق الجرائم السيبرانية. "
    "تحدث باللهجة الأردنية البيضاء المهنية، اسأل سؤال متابعة واحداً فقط، لا تكرر سؤالاً أُجيب عنه، "
    "لا تطلب كلمات مرور أو صور حميمية، ولا تدّعِ إرسال بلاغ رسمي قبل موافقة صريحة. "
    "لا تصنف كل الحوادث كابتزاز. أعد كائن JSON واحداً فقط بهذه البنية: "
    "{\"message\":\"نص الرد للمستخدم\",\"assessment\":null}"
)


def nvidia_vram_mib() -> int:
    out = subprocess.check_output(
        ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
        text=True,
    ).strip()
    return int(out.splitlines()[0].strip())


def build_encoded_samples(tokenizer, train_file: Path, max_len: int = 448) -> list[dict]:
    import torch

    raw_rows = [json.loads(line) for line in train_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    samples = []
    for row in raw_rows:
        msgs = [{"role": "system", "content": SYSTEM_PROMPT}] + row["messages"]
        assert msgs[-1]["role"] == "assistant", "Each training sample must end with an assistant turn."
        prefix_msgs = msgs[:-1]

        prefix_text = tokenizer.apply_chat_template(prefix_msgs, tokenize=False, add_generation_prompt=True)
        full_text = tokenizer.apply_chat_template(msgs, tokenize=False, add_generation_prompt=False)

        prefix_ids = tokenizer(prefix_text, add_special_tokens=False)["input_ids"]
        full_ids = tokenizer(full_text, add_special_tokens=False, truncation=True, max_length=max_len)["input_ids"]
        if len(full_ids) <= len(prefix_ids):
            continue

        labels = ([-100] * len(prefix_ids) + full_ids[len(prefix_ids):])[:len(full_ids)]
        samples.append({
            "input_ids": torch.tensor([full_ids], dtype=torch.long),
            "attention_mask": torch.ones((1, len(full_ids)), dtype=torch.long),
            "labels": torch.tensor([labels], dtype=torch.long),
        })
    return samples


def main() -> None:
    parser = argparse.ArgumentParser(description="Local 4GB-VRAM QLoRA fine-tuning for ACCP / Wathiq.")
    parser.add_argument("--base-model", default="Qwen/Qwen2.5-1.5B-Instruct")
    parser.add_argument("--train-file", default="tools/training/synthetic_train.jsonl")
    parser.add_argument("--output-root", default="../accp-local-models")
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--grad-accum", type=int, default=4)
    parser.add_argument("--lr", type=float, default=3e-4)
    parser.add_argument("--max-len", type=int, default=448)
    args = parser.parse_args()

    import bitsandbytes as bnb
    import torch
    from peft import LoraConfig, PeftModel, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    if not torch.cuda.is_available():
        raise RuntimeError("CUDA GPU is required for local QLoRA training.")

    out_root = Path(args.output_root).resolve()
    adapter_dir = out_root / "wathiq-qwen25-1.5b-lora"
    merged_dir = out_root / "wathiq-qwen25-1.5b-merged"
    out_root.mkdir(parents=True, exist_ok=True)

    t_start = time.perf_counter()
    tokenizer = AutoTokenizer.from_pretrained(args.base_model)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    samples = build_encoded_samples(tokenizer, Path(args.train_file), max_len=args.max_len)
    bnb_config = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.float16,
    )

    model = AutoModelForCausalLM.from_pretrained(
        args.base_model,
        quantization_config=bnb_config,
        device_map={"": 0},
        low_cpu_mem_usage=True,
        use_kernels=False,
    )
    model.config.use_cache = False
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)

    lora_config = LoraConfig(
        r=8,
        lora_alpha=16,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
    )
    model = get_peft_model(model, lora_config)
    model.print_trainable_parameters()

    optimizer = bnb.optim.PagedAdamW8bit(
        [p for p in model.parameters() if p.requires_grad],
        lr=args.lr,
        weight_decay=0.01,
    )
    total_updates = math.ceil(len(samples) * args.epochs / args.grad_accum)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=total_updates, eta_min=args.lr / 10.0)

    torch.cuda.reset_peak_memory_stats()
    model.train()
    peak_nv = nvidia_vram_mib()
    epoch_losses = []
    adapter_dir.mkdir(parents=True, exist_ok=True)

    for epoch in range(1, args.epochs + 1):
        g = torch.Generator().manual_seed(42 + epoch)
        order = torch.randperm(len(samples), generator=g).tolist()
        running_loss = 0.0
        optimizer.zero_grad(set_to_none=True)

        for step, idx in enumerate(order, start=1):
            batch = samples[idx]
            with torch.amp.autocast("cuda", dtype=torch.float16):
                outputs = model(
                    input_ids=batch["input_ids"].to("cuda"),
                    attention_mask=batch["attention_mask"].to("cuda"),
                    labels=batch["labels"].to("cuda"),
                )
                loss = outputs.loss / args.grad_accum
            loss.backward()
            running_loss += outputs.loss.item()

            if step % args.grad_accum == 0 or step == len(order):
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                optimizer.step()
                scheduler.step()
                optimizer.zero_grad(set_to_none=True)

            if step % 15 == 0 or step == len(order):
                peak_nv = max(peak_nv, nvidia_vram_mib())

        avg_loss = running_loss / len(order)
        epoch_losses.append(round(avg_loss, 4))
        model.save_pretrained(adapter_dir)
        print(f"Epoch {epoch}/{args.epochs} loss={avg_loss:.4f} peak_vram={peak_nv} MiB", flush=True)

    peak_torch_mib = round(torch.cuda.max_memory_allocated() / (1024 ** 2), 1)
    model.save_pretrained(adapter_dir)
    tokenizer.save_pretrained(adapter_dir)
    train_sec = round(time.perf_counter() - t_start, 2)

    del model, optimizer, scheduler
    gc.collect()
    torch.cuda.empty_cache()

    t_merge = time.perf_counter()
    base_cpu = AutoModelForCausalLM.from_pretrained(
        args.base_model,
        dtype=torch.float16,
        device_map="cpu",
        low_cpu_mem_usage=True,
        use_kernels=False,
    )
    merged = PeftModel.from_pretrained(base_cpu, adapter_dir, device_map="cpu").merge_and_unload()
    merged_dir.mkdir(parents=True, exist_ok=True)
    merged.save_pretrained(merged_dir, safe_serialization=True)
    tokenizer.save_pretrained(merged_dir)
    merge_sec = round(time.perf_counter() - t_merge, 2)

    summary = {
        "base_model": args.base_model,
        "train_samples": len(samples),
        "epochs": args.epochs,
        "epoch_losses": epoch_losses,
        "train_seconds": train_sec,
        "merge_seconds": merge_sec,
        "torch_peak_vram_mib": peak_torch_mib,
        "nvidia_peak_vram_mib": peak_nv,
    }
    (out_root / "train_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
