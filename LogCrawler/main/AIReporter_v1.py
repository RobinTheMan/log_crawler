## Robert Wierzal & Stefan West || init 11/12/2026 || AIReporter v1.0 ##
## Sends a log plus the analyzer's verified facts to the ISU Sushi AI server and returns a readable report. ##

import json
import os
import re
import time
from pathlib import Path

import requests


# Server settings come from environment variables so no key is ever hard-coded.
DEFAULT_BASE_URL = "http://sushi.it.ilstu.edu:8080"
DEFAULT_MODEL = "gpt-oss:latest"
REQUEST_TIMEOUT_SECONDS = 600
# Roughly 1,500 log lines; larger logs are cut so the request stays within the model's context window.
MAX_LOG_CHARS = 300_000


# The system prompt fixes the report layout so every report has the same sections.
SYSTEM_PROMPT = """You are a digital forensics analyst reviewing web server logs for an incident report.

You are given:
1. VERIFIED FACTS: statistics computed by a deterministic analyzer. These numbers are exact.
   Use them for any counts, totals, or time ranges.
2. RAW LOG: the log records, each prefixed with its line number (for example "L42:").

Your job is to identify suspicious or malicious activity and write a clear, actionable report
for a security analyst.

Rules:
- Base every finding on evidence in the data. Cite specific line numbers, source IPs,
  usernames, endpoints, and timestamps.
- Use the VERIFIED FACTS for exact counts. If you estimate a count from the raw log,
  say "approximately".
- Never invent records, IPs, users, or events that are not in the data.
- Consider, but do not limit yourself to: request floods / DoS, brute force and password
  spraying, IDOR or enumeration of object IDs, path scanning or probing, unusual user agents,
  suspicious status-code patterns, off-hours activity, and data exfiltration.
- If nothing is suspicious, say so plainly. Do not exaggerate.
- Severity levels: Critical, High, Medium, Low, Informational.

Write plain text (no markdown tables) in exactly this format:

EXECUTIVE SUMMARY
Overall risk: <Critical | High | Medium | Low | None>
<2-4 sentences summarizing what happened>

FINDINGS
[1] <Short title> - Severity: <level>
    Who: <IPs and/or usernames involved>
    When: <time range>
    Evidence: <specific lines and observations>
    Why it matters: <1-2 sentences>
(Repeat for each finding, most severe first. Write "None" if there are no findings.)

RECOMMENDED ACTIONS
1. <specific action tied to a finding>

LIMITATIONS
- <what could not be determined from this data>
"""


# Raised whenever an AI report cannot be produced; the crawler catches it and falls back.
class AIReportError(Exception):
    pass


# Prefix each line with its number so the AI can cite exact lines as evidence.
def _prepare_log(file_path):
    text = Path(file_path).read_text(encoding="utf-8", errors="replace")
    numbered_lines = []
    total_chars = 0
    truncated = False

    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        numbered = f"L{line_number}: {line}"
        if total_chars + len(numbered) > MAX_LOG_CHARS:
            truncated = True
            break
        numbered_lines.append(numbered)
        total_chars += len(numbered) + 1

    return "\n".join(numbered_lines), truncated


# Send the analyzer facts without the bulky per-line warning list, which is summarized instead.
def _facts_for_ai(report):
    facts = {key: value for key, value in report.items() if key != "field_warnings"}
    facts["field_warning_count"] = len(report.get("field_warnings", []))
    return json.dumps(facts, indent=2, default=str)


# Some reasoning models wrap hidden thinking in <think> tags; keep only the final answer.
def _clean_reply(text):
    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()


def generate_ai_report(file_path, report):
    api_key = os.environ.get("SUSHI_API_KEY")
    if not api_key:
        raise AIReportError("SUSHI_API_KEY environment variable is not set")

    base_url = os.environ.get("SUSHI_BASE_URL", DEFAULT_BASE_URL).rstrip("/")
    model = os.environ.get("SUSHI_MODEL", DEFAULT_MODEL)

    log_text, truncated = _prepare_log(file_path)
    truncation_note = (
        "\nNOTE: The raw log was truncated to fit the request. The VERIFIED FACTS still "
        "cover the entire file; mention this in LIMITATIONS.\n"
        if truncated else ""
    )
    user_message = (
        f"VERIFIED FACTS:\n{_facts_for_ai(report)}\n\n"
        f"RAW LOG:{truncation_note}\n{log_text}"
    )

    started = time.monotonic()
    try:
        response = requests.post(
            f"{base_url}/api/chat/completions",
            headers={"Authorization": f"Bearer {api_key}"},
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_message},
                ],
            },
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except requests.RequestException as error:
        # Covers no VPN, server down, DNS failure, and timeouts.
        raise AIReportError(f"Could not reach AI server: {error}") from error

    if response.status_code != 200:
        raise AIReportError(f"AI server returned HTTP {response.status_code}: {response.text[:200]}")

    try:
        data = response.json()
        reply = _clean_reply(data["choices"][0]["message"]["content"])
    except (ValueError, KeyError, IndexError, TypeError) as error:
        raise AIReportError("AI server returned an unexpected response format") from error

    if not reply:
        raise AIReportError("AI server returned an empty report")

    usage = data.get("usage", {})
    return {
        "text": reply,
        "model": model,
        "duration_seconds": time.monotonic() - started,
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "log_truncated": truncated,
    }
