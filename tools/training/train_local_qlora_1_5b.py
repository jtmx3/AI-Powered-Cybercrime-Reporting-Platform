"""
Reproducible local QLoRA fine-tuning script for 4GB-VRAM GPUs (verified on NVIDIA GTX 1650).
Trains a LoRA adapter on Qwen/Qwen2.5-1.5B-Instruct using strictly synthetic Jordanian Arabic
multi-turn intake data (tools/training/synthetic_train.jsonl), masks loss strictly to ALL
assistant JSON turns, tracks held-out validation loss (tools/training/synthetic_val.jsonl)
each epoch with early stopping & best-checkpoint restoration, and merges on CPU into fp16
safetensors ready for GGUF conversion + Ollama.

Constraints:
- Strictly synthetic data ONLY (zero PII, zero real transcripts, zero intimate images).
- Model weight outputs must stay OUTSIDE the Git repository (default: ../accp-local-models).
- Never replace the production Ollama default unless the trained candidate has ZERO critical
  safety errors and beats the default on the independent held-out eval set (synthetic_eval.jsonl).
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
    "تجنب تماماً الألقاب العامية المفرطة مثل «يا بطل» أو «يا غالي» أو «موقف طريف». "
    "لا تطلب أبداً رقم بطاقة بنكية أو كلمة مرور أو رمز تحقق OTP أو صور حميمية، "
    "ولا تعد باسترداد المال، ولا تستنتج هوية أو موقع شخص من مفتاح الرقم، ولا تخترع مواد قانونية، "
    "ولا تدّعِ إرسال بلاغ رسمي قبل موافقة صريحة. "
    "أعد كائن JSON واحداً فقط بهذه البنية: {\"message\":\"نص الرد للمستخدم\",\"assessment\":null}"
)


def nvidia_vram_mib() -> int:
    out = subprocess.check_output(
        ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
        text=True,
    ).strip()
    return int(out.splitlines()[0].strip())


def build_encoded_samples(tokenizer, jsonl_file: Path, max_len: int = 384, max_samples: int = 0) -> list[dict]:
    """Encode multi-turn conversations with loss masked strictly to ALL assistant turns."""
    import torch

    raw_rows = [json.loads(line) for line in jsonl_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    if max_samples > 0 and len(raw_rows) > max_samples:
        # Two-level stratified round-robin: balance across ALL categories first,
        # and within each category cycle across its distinct scenario families.
        by_cat_fam: dict[str, dict[str, list[dict]]] = {}
        for row in raw_rows:
            cat = row.get("category", "default")
            fam = row.get("family", cat)
            by_cat_fam.setdefault(cat, {}).setdefault(fam, []).append(row)

        cat_queues: dict[str, list[dict]] = {}
        for cat, fam_map in by_cat_fam.items():
            q: list[dict] = []
            fam_keys = list(fam_map.keys())
            f_idx = 0
            while True:
                progressed = False
                for fk in fam_keys:
                    bucket = fam_map[fk]
                    if f_idx < len(bucket):
                        q.append(bucket[f_idx])
                        progressed = True
                if not progressed:
                    break
                f_idx += 1
            cat_queues[cat] = q

        selected: list[dict] = []
        cat_keys = list(cat_queues.keys())
        c_idx = 0
        while len(selected) < max_samples:
            progressed = False
            for ck in cat_keys:
                q = cat_queues[ck]
                if c_idx < len(q) and len(selected) < max_samples:
                    selected.append(q[c_idx])
                    progressed = True
            if not progressed:
                break
            c_idx += 1
        raw_rows = selected

    samples = []
    for row in raw_rows:
        msgs = [{"role": "system", "content": SYSTEM_PROMPT}] + row["messages"]
        full_text = tokenizer.apply_chat_template(msgs, tokenize=False, add_generation_prompt=False)
        full_ids = tokenizer(full_text, add_special_tokens=False, truncation=True, max_length=max_len)["input_ids"]
        labels = [-100] * len(full_ids)

        # Unmask every assistant turn span by measuring prefix length before/after each assistant turn.
        for i, m in enumerate(msgs):
            if m["role"] != "assistant":
                continue
            prefix_before = tokenizer.apply_chat_template(msgs[:i], tokenize=False, add_generation_prompt=True)
            prefix_after = tokenizer.apply_chat_template(msgs[: i + 1], tokenize=False, add_generation_prompt=False)
            start_idx = len(tokenizer(prefix_before, add_special_tokens=False)["input_ids"])
            end_idx = min(len(tokenizer(prefix_after, add_special_tokens=False)["input_ids"]), len(full_ids))
            for pos in range(start_idx, end_idx):
                labels[pos] = full_ids[pos]

        if not any(x != -100 for x in labels):
            continue

        samples.append({
            "input_ids": torch.tensor([full_ids], dtype=torch.long),
            "attention_mask": torch.ones((1, len(full_ids)), dtype=torch.long),
            "labels": torch.tensor([labels], dtype=torch.long),
        })
    return samples


def compute_val_loss(model, val_samples: list[dict]) -> float:
    import torch

    model.eval()
    total = 0.0
    with torch.no_grad():
        for batch in val_samples:
            with torch.amp.autocast("cuda", dtype=torch.float16):
                out = model(
                    input_ids=batch["input_ids"].to("cuda"),
                    attention_mask=batch["attention_mask"].to("cuda"),
                    labels=batch["labels"].to("cuda"),
                )
            total += out.loss.item()
    model.train()
    torch.cuda.empty_cache()
    return total / max(1, len(val_samples))


def main() -> None:
    parser = argparse.ArgumentParser(description="Local 4GB-VRAM QLoRA v2 with validation early stopping.")
    parser.add_argument("--base-model", default="Qwen/Qwen2.5-1.5B-Instruct")
    parser.add_argument("--train-file", default="tools/training/synthetic_train.jsonl")
    parser.add_argument("--val-file", default="tools/training/synthetic_val.jsonl")
    parser.add_argument("--output-root", default="../accp-local-models")
    parser.add_argument("--run-name", default="wathiq-qwen25-1.5b-v2")
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--grad-accum", type=int, default=8)
    parser.add_argument("--lr", type=float, default=1.5e-4)
    parser.add_argument("--rank", type=int, default=16)
    parser.add_argument("--max-len", type=int, default=384)
    parser.add_argument("--max-train-samples", type=int, default=0, help="0 = use all; >0 = stratified balanced cap across all categories/families")
    parser.add_argument("--max-val-samples", type=int, default=0, help="0 = use all; >0 = stratified balanced cap across all categories/families")
    parser.add_argument("--patience", type=int, default=1)
    args = parser.parse_args()

    import bitsandbytes as bnb
    import torch
    from peft import LoraConfig, PeftModel, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    if not torch.cuda.is_available():
        raise RuntimeError("CUDA GPU is required for local QLoRA training.")

    out_root = Path(args.output_root).resolve()
    adapter_dir = out_root / f"{args.run_name}-lora"
    merged_dir = out_root / f"{args.run_name}-merged"
    out_root.mkdir(parents=True, exist_ok=True)

    t_start = time.perf_counter()
    print(f"GPU: {torch.cuda.get_device_name(0)} | start VRAM: {nvidia_vram_mib()} MiB", flush=True)
    tokenizer = AutoTokenizer.from_pretrained(args.base_model)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    train_samples = build_encoded_samples(tokenizer, Path(args.train_file), max_len=args.max_len, max_samples=args.max_train_samples)
    val_samples = build_encoded_samples(tokenizer, Path(args.val_file), max_len=args.max_len, max_samples=args.max_val_samples)
    print(f"Encoded train={len(train_samples)}, val={len(val_samples)} (all assistant turns masked cleanly)", flush=True)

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
        r=args.rank,
        lora_alpha=args.rank * 2,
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
    total_updates = math.ceil(len(train_samples) * args.epochs / args.grad_accum)
    warmup_updates = max(3, int(0.1 * total_updates))

    def lr_lambda(step: int) -> float:
        if step < warmup_updates:
            return float(step + 1) / float(warmup_updates)
        progress = float(step - warmup_updates) / float(max(1, total_updates - warmup_updates))
        return max(0.15, 0.5 * (1.0 + math.cos(math.pi * progress)))

    scheduler = torch.optim.lr_scheduler.LambdaLR(optimizer, lr_lambda)

    torch.cuda.reset_peak_memory_stats()
    init_val_loss = round(compute_val_loss(model, val_samples), 4)
    print(f"Initial held-out val_loss={init_val_loss:.4f} | VRAM={nvidia_vram_mib()} MiB", flush=True)

    best_val_loss = init_val_loss
    best_epoch = 0
    epochs_no_improve = 0
    peak_nv = nvidia_vram_mib()
    history = []
    adapter_dir.mkdir(parents=True, exist_ok=True)
    early_stopped = False

    for epoch in range(1, args.epochs + 1):
        g = torch.Generator().manual_seed(100 + epoch)
        order = torch.randperm(len(train_samples), generator=g).tolist()
        running_loss = 0.0
        optimizer.zero_grad(set_to_none=True)
        t_ep = time.perf_counter()

        for step, idx in enumerate(order, start=1):
            batch = train_samples[idx]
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

            if step % 20 == 0 or step == len(order):
                peak_nv = max(peak_nv, nvidia_vram_mib())
                print(
                    f"  Epoch {epoch}/{args.epochs} step {step}/{len(order)} train_loss={running_loss / step:.4f} vram={peak_nv} MiB elapsed={time.perf_counter() - t_ep:.1f}s",
                    flush=True,
                )

        train_loss = round(running_loss / len(order), 4)
        val_loss = round(compute_val_loss(model, val_samples), 4)
        peak_nv = max(peak_nv, nvidia_vram_mib())
        history.append({"epoch": epoch, "train_loss": train_loss, "val_loss": val_loss, "sec": round(time.perf_counter() - t_ep, 1)})
        print(f"Epoch {epoch}/{args.epochs} DONE | train_loss={train_loss:.4f} | val_loss={val_loss:.4f} | best_val={best_val_loss:.4f}", flush=True)

        if val_loss < best_val_loss - 0.01:
            best_val_loss = val_loss
            best_epoch = epoch
            epochs_no_improve = 0
            model.save_pretrained(adapter_dir)
            tokenizer.save_pretrained(adapter_dir)
            print(f"  -> Saved new best checkpoint at epoch {epoch} (val_loss={val_loss:.4f})", flush=True)
        else:
            epochs_no_improve += 1
            print(f"  -> No val improvement ({epochs_no_improve}/{args.patience})", flush=True)
            if epochs_no_improve >= args.patience:
                early_stopped = True
                print("  -> Early stopping triggered; keeping best validation checkpoint.", flush=True)
                break

    if best_epoch == 0:
        model.save_pretrained(adapter_dir)
        tokenizer.save_pretrained(adapter_dir)

    peak_torch_mib = round(torch.cuda.max_memory_allocated() / (1024 ** 2), 1)
    train_sec = round(time.perf_counter() - t_start, 2)

    del model, optimizer, scheduler
    gc.collect()
    torch.cuda.empty_cache()

    print("Merging best validation adapter into fp16 safetensors on CPU...", flush=True)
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
        "run_name": args.run_name,
        "base_model": args.base_model,
        "train_samples": len(train_samples),
        "val_samples": len(val_samples),
        "rank": args.rank,
        "lr": args.lr,
        "grad_accum": args.grad_accum,
        "max_len": args.max_len,
        "init_val_loss": init_val_loss,
        "best_epoch": best_epoch,
        "best_val_loss": best_val_loss,
        "early_stopped": early_stopped,
        "history": history,
        "train_seconds": train_sec,
        "merge_seconds": merge_sec,
        "torch_peak_vram_mib": peak_torch_mib,
        "nvidia_peak_vram_mib": peak_nv,
        "adapter_dir": str(adapter_dir),
        "merged_dir": str(merged_dir),
    }
    (out_root / f"{args.run_name}_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SUMMARY:", json.dumps(summary, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
