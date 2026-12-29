import json
import os
import re
import time
from pathlib import Path
from typing import Dict, List, Optional
import requests
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parents[2]
load_dotenv(ROOT_DIR / ".env", override=True)
ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/interactions"
_LAST_CALL = 0.0
_API_CALL_COUNT = 0


def reset_api_call_count() -> None:
    global _API_CALL_COUNT
    _API_CALL_COUNT = 0


def get_api_call_count() -> int:
    return _API_CALL_COUNT


def _extract_text(data: Dict) -> str:
    texts: List[str] = []
    for key in ("steps", "outputs"):
        for item in data.get(key, []) or []:
            if item.get("type") == "model_output":
                for c in item.get("content", []) or []:
                    if c.get("type") == "text" and c.get("text"):
                        texts.append(c["text"])
            elif item.get("type") == "text" and item.get("text"):
                texts.append(item["text"])
    return "\n".join(texts).strip()


def call_llm(prompt: str, max_retries: int = 5, temperature: Optional[float] = None) -> str:
    global _LAST_CALL, _API_CALL_COUNT
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
    if temperature is None:
        raw_temp = os.getenv("GEMINI_TEMPERATURE", "0.0").strip()
        try:
            temperature = float(raw_temp)
        except ValueError:
            temperature = 0.0
    headers = {"Content-Type": "application/json", "x-goog-api-key": api_key}
    payload = {
        "model": model,
        "input": prompt,
        "generation_config": {"temperature": temperature},
    }
    last_err = ""
    for attempt in range(max_retries):
        gap = 4.2 - (time.time() - _LAST_CALL)
        if gap > 0:
            time.sleep(gap)
        _LAST_CALL = time.time()
        _API_CALL_COUNT += 1
        try:
            resp = requests.post(ENDPOINT, headers=headers, json=payload, timeout=45)
            data = resp.json()
            if resp.status_code == 200 and "error" not in data:
                txt = _extract_text(data)
                if txt:
                    return txt
                last_err = f"Empty text: {str(data)[:120]}"
            else:
                last_err = f"HTTP {resp.status_code} ({model}): {str(data)[:140]}"
        except Exception as e:
            last_err = f"Request error ({model}): {e}"
        wait = 5 * (attempt + 1)
        print(f"  [retry {attempt+1}/{max_retries}, cho {wait}s] {last_err}", flush=True)
        time.sleep(wait)
    raise RuntimeError(f"Goi API that bai: {last_err}")


def extract_json(raw_text: str) -> Dict:
    s = raw_text.strip()
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", s, flags=re.DOTALL)
    if m:
        s = m.group(1)
    else:
        a, b = s.find("{"), s.rfind("}")
        if a != -1 and b > a:
            s = s[a : b + 1]
    return json.loads(s)
