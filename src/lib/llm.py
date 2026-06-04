from __future__ import annotations

import copy
import json
import os
import re
from datetime import datetime, timezone
from difflib import get_close_matches
from pathlib import Path
from typing import Any, Dict, List, Optional

from .utils import normalize_output_to_schema

_MINSEOP_TEST_DIR = Path(__file__).resolve().parents[2] / "minseop_test"
_DIFF_LOG_PATH = _MINSEOP_TEST_DIR / "llm_normalize_diff.jsonl"


def _log_normalize_diff(
    prev_data: Dict[str, Any],
    data: Dict[str, Any],
    schema: Dict[str, Any],
    context: Dict[str, Any],
    *,
    seq: int,
) -> None:
    _MINSEOP_TEST_DIR.mkdir(parents=True, exist_ok=True)
    record = {
        "seq": seq,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "prev_data": prev_data,
        "data": data,
        "schema": schema,
        "context": context,
    }
    with _DIFF_LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def _parse_json_object(text: str) -> Dict[str, Any]:
    text = text.strip()
    if not text:
        raise ValueError("empty LLM response")
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", text, flags=re.DOTALL)
    if match:
        parsed = json.loads(match.group(0))
        if isinstance(parsed, dict):
            return parsed
    raise ValueError(f"could not parse JSON from LLM response: {text[:200]!r}")


def _resolve_name_deterministic(raw_name: str, allowed_names: List[str]) -> Optional[str]:
    if not raw_name or not allowed_names:
        return None
    key = str(raw_name).strip()
    for candidate in allowed_names:
        if candidate.lower() == key.lower():
            return candidate
    matches = get_close_matches(key, allowed_names, n=1, cutoff=0.75)
    return matches[0] if matches else None


def _get_name_field(data: Dict[str, Any], entity: str) -> Optional[str]:
    if entity == "method":
        method = data.get("method")
        if isinstance(method, dict):
            name = method.get("name")
            return str(name) if name is not None else None
        return None
    if entity == "command":
        command = data.get("command")
        return str(command) if command is not None else None
    return None


def _set_name_field(data: Dict[str, Any], entity: str, name: str) -> None:
    if entity == "method":
        method = data.setdefault("method", {})
        if not isinstance(method, dict):
            method = {}
            data["method"] = method
        method["name"] = name
        return
    if entity == "command":
        data["command"] = name

def _needs_structure_llm(data: Dict[str, Any], schema: Dict[str, Any], context: Dict[str, Any]) -> bool:
    if context.get("role") == "output":
        return not all(key in data for key in schema)
    entity = context.get("entity")
    if entity == "method":
        method = data.get("method")
        if not isinstance(method, dict):
            return True
        args = method.get("args")
        if isinstance(args, list):
            return True
        if not isinstance(args, dict) or "required" not in args:
            return True
    if entity == "command":
        args = data.get("args")
        if isinstance(args, list):
            return True
    return False


class LLMClient:
    '''
    Interface for interacting with a language model. The main purpose of this class is to provide a method for normalizing LLM output according to a specified schema.
    '''
    use_llm: bool = True
    cnt: int = 0
    def normalize(
        self,
        output: Dict[str, Any],
        schema: Dict[str, Any],
        context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        context = dict(context or {})
        data = copy.deepcopy(output) if isinstance(output, dict) else {}
        if context.get("role") == "input":
            allowed_names = context.get("allowed_names") or []
            entity = context.get("entity")
            if allowed_names and entity in {"method", "command"}:
                data = self._ensure_registered_name(data, entity, allowed_names)
        
        if self.use_llm and _needs_structure_llm(data, schema, context):
            prev_data = data
            data = self._normalize_structure_with_llm(data, schema, context)
            if prev_data != data:
                type(self).cnt += 1
                _log_normalize_diff(
                    prev_data, data, schema, context, seq=type(self).cnt
                )
        return data

    def _ensure_registered_name(
        self,
        data: Dict[str, Any],
        entity: str,
        allowed_names: List[str],
    ) -> Dict[str, Any]:
        current = _get_name_field(data, entity)
        if current and current in allowed_names:
            return data

        resolved = _resolve_name_deterministic(current or "", allowed_names)
        if resolved is None and self.use_llm:
            resolved = self._resolve_name_with_llm(current or "", allowed_names)

        if resolved is not None:
            _set_name_field(data, entity, resolved)
        return data

    def _resolve_name_with_llm(self, current: str, allowed_names: List[str]) -> Optional[str]:
        prompt = (
            "Pick exactly one name from ALLOWED_NAMES that best matches CURRENT.\n"
            'Reply with JSON only: {"name": "<exact string from ALLOWED_NAMES>"}\n\n'
            f"CURRENT: {json.dumps(current, ensure_ascii=False)}\n"
            f"ALLOWED_NAMES: {json.dumps(allowed_names, ensure_ascii=False)}\n"
        )
        text = self._generate(prompt, max_new_tokens=128)
        parsed = _parse_json_object(text)
        name = parsed.get("name")
        if isinstance(name, str) and name in allowed_names:
            return name
        return None

    def _normalize_structure_with_llm(
        self,
        data: Dict[str, Any],
        schema: Dict[str, Any],
        context: Dict[str, Any],
    ) -> Dict[str, Any]:
        prompt = self._build_structure_prompt(data, schema, context)
        text = self._generate(prompt, max_new_tokens=2048)
        parsed = _parse_json_object(text)
        if isinstance(parsed, dict):
            return parsed
        return data

    def _build_structure_prompt(
        self,
        data: Dict[str, Any],
        schema: Dict[str, Any],
        context: Dict[str, Any],
    ) -> str:
        role = context.get("role", "unknown")
        entity = context.get("entity", "unknown")
        canonical = context.get("method") or context.get("command") or "N/A"
        lines = [
            "You normalize Opal test trajectory JSON.",
            f"ROLE: {role}",
            f"ENTITY: {entity}",
            f"CANONICAL_NAME: {canonical}",
            "",
            "TARGET_SCHEMA:",
            json.dumps(schema, ensure_ascii=False, indent=2),
            "",
            "RAW_JSON:",
            json.dumps(data, ensure_ascii=False, indent=2),
            "",
            "INSTRUCTIONS:",
            "- Reply with a single JSON object only, no markdown.",
            "- Satisfy TARGET_SCHEMA; preserve semantic values when possible.",
        ]
        if role == "input" and entity == "method":
            lines.append(
                "- method.args must use {required: {}, optional: {}}."
            )
        if role == "output" and entity == "method":
            lines.append(
                f'- Do not rename the method; canonical name is "{canonical}".'
            )
        if role == "output" and entity == "command":
            lines.append(
                f'- command field must be "{canonical}" when schema includes command.'
            )
        lines.append("")
        lines.append("NORMALIZED_JSON:")
        return "\n".join(lines)

    def _generate(self, prompt: str, max_new_tokens: int = 512) -> str:
        raise NotImplementedError


class NoOpLLMClient(LLMClient):
    '''
    Deterministic name resolution only; skips structure LLM calls.
    '''
    use_llm = False

    def _generate(self, prompt: str, max_new_tokens: int = 512) -> str:
        raise NotImplementedError("NoOpLLMClient does not call an LLM")


_JSON_SYSTEM_PROMPT = (
    "You are a strict JSON normalizer. "
    "Respond with exactly one valid JSON object and nothing else: "
    "no markdown, no code fences, no explanations, no preamble, no repetition."
)


class TransformersLLMClient(LLMClient):
    '''
    Local Hugging Face causal LM backend for normalize prompts.
    '''

    def __init__(
        self,
        model_name: str,
        *,
        max_input_length: int = 8192,
        device: Optional[Any] = None,
    ) -> None:
        self.model_name = model_name
        self.max_input_length = max_input_length
        if device is None:
            import torch

            device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.device = device
        self._model = None
        self._tokenizer = None

    def _build_chat_prompt(self, user_content: str) -> str:
        messages = [
            {"role": "system", "content": _JSON_SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ]
        template = getattr(self._tokenizer, "chat_template", None)
        if template:
            try:
                return self._tokenizer.apply_chat_template(
                    messages,
                    tokenize=False,
                    add_generation_prompt=True,
                    enable_thinking=False,
                )
            except TypeError:
                return self._tokenizer.apply_chat_template(
                    messages,
                    tokenize=False,
                    add_generation_prompt=True,
                )
        return (
            f"System: {_JSON_SYSTEM_PROMPT}\n"
            f"User: {user_content}\n"
            "Assistant:"
        )

    def _load(self) -> None:
        if self._model is not None:
            return
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer

        self._tokenizer = AutoTokenizer.from_pretrained(
            self.model_name,
            trust_remote_code=True,
        )
        self._model = AutoModelForCausalLM.from_pretrained(
            self.model_name,
            torch_dtype=torch.bfloat16 if self.device.type == "cuda" else torch.float32,
            trust_remote_code=True,
        ).to(self.device)
        self._model.eval()

    def _generate(self, prompt: str, max_new_tokens: int = 512) -> str:
        import torch

        self._load()
        chat_prompt = self._build_chat_prompt(prompt)
        inputs = self._tokenizer(
            chat_prompt,
            return_tensors="pt",
            truncation=True,
            max_length=self.max_input_length,
        )
        device = next(self._model.parameters()).device
        inputs = {key: value.to(device) for key, value in inputs.items()}
        pad_token_id = self._tokenizer.pad_token_id
        if pad_token_id is None:
            pad_token_id = self._tokenizer.eos_token_id
        with torch.no_grad():
            output_ids = self._model.generate(
                **inputs,
                max_new_tokens=max_new_tokens,
                do_sample=False,
                pad_token_id=pad_token_id,
            )
        new_tokens = output_ids[0, inputs["input_ids"].shape[1] :]
        return self._tokenizer.decode(new_tokens, skip_special_tokens=True).strip()


def create_default_llm_client() -> LLMClient:
    """LLM normalize is opt-in. Set OPAL_USE_LLM=1 to enable TransformersLLMClient."""
    use_llm = os.environ.get("USE_LLM", "1").strip().lower() in {"1", "true", "yes"}
    if not use_llm:
        return NoOpLLMClient()
    model_name = os.environ.get("MODEL_NAME", "Qwen/Qwen3.5-9B").strip()
    if model_name:
        return TransformersLLMClient(model_name)
    return NoOpLLMClient()
