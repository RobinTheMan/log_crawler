# LogCrawler

**Author:** Robert Wierzal & Stefan West  **Updated:** 11/12/2026
**LogCrawler Ver:** 3.0  **LogAnalyzer Ver:** 2.0  **AIReporter Ver:** 1.0

A scheduled batch tool for analyzing JSON Lines (JSONL) web request logs exported or converted from IDS, firewall, or web-server sources. Place logs in `Logs/new_logs`; the crawler analyzes each eligible file, uses an AI model to write a readable, actionable incident report to `Reports`, and moves successfully processed logs to `Logs/old_logs`.

The analyzer computes exact, deterministic facts (counts, time ranges, detection signals). The AI reviews the full log alongside those facts, identifies suspicious activity, and writes the report. Every AI report includes the analyzer's facts as an appendix so its claims can be verified. If the AI is unavailable, the crawler falls back to the facts-only report.

This project began as part of AutoInfoSecPy-project, a final project for IT 170, Scripting Languages and Automation (December 2024), and was extended with AI reporting for IT 360, Digital Forensics.

The crawler runs only when invoked. It does not connect directly to security devices or watch the input directory continuously, so the log source must deliver files in the expected JSONL format.

## Features

- Batch processing of numbered JSONL logs in numeric order
- Tolerant parsing: malformed lines and missing fields are reported, not fatal
- Deterministic analysis: record counts, top source IPs, per-field counts, time range, response-time statistics, and detection signals
- AI-generated reports with an executive summary, severity-rated findings with cited evidence (line numbers, IPs, usernames), recommended actions, and limitations
- Verifiable output: analyzer facts are appended to every AI report
- Automatic fallback to the facts-only report if the AI server is unreachable
- Automatic archiving of processed logs, with duplicate-name protection

## Quick Start

**Requirements:**
- Python 3
- The `requests` package (`pip install -r requirements.txt`)
- For AI reports: an approved account on the ISU Sushi AI server, an API key, and a connection to the ISU network (VPN if off campus)

### 1. Download

Clone the repository:

```
git clone https://github.com/stefanwest54/LogCrawler.git
cd LogCrawler
```

Or download the ZIP from GitHub (Code > Download ZIP) and extract it. The extracted folder is named `LogCrawler-main`, so use `cd LogCrawler-main` in the steps below.

### 2. Install dependencies

```
py -m pip install -r requirements.txt
```

### 3. Set your API key

Set the key for the current PowerShell window:

```powershell
$env:SUSHI_API_KEY = "sk-..."
```

Or save it permanently for your Windows user account (reopen PowerShell afterward):

```powershell
[Environment]::SetEnvironmentVariable("SUSHI_API_KEY", "sk-...", "User")
```

Never hard-code the key in a script or commit it to the repository.

### 4. Check that it runs

```
py .\Main\LogCrawler_v3.py /Help
```

This prints the command summary and works even when no logs are present. If `py` is not available, use `python` instead.

### 5. Process the sample logs

```
py .\Main\LogCrawler_v3.py /NewLogs
```

Expected result:
- A report such as `log_1_report.txt` appears in `Reports`.
- The processed input file (for example `log_1.jsonl`) moves from `Logs\new_logs` to `Logs\old_logs`.
- The terminal shows `[AI]` for AI reports or `[fallback]` with the reason if the AI was unavailable.

> **Note:** `/NewLogs` moves successfully processed files out of `new_logs`. To run the sample again, copy the file back from `Logs\old_logs` into `Logs\new_logs`.

To skip AI and produce facts-only reports:

```
py .\Main\LogCrawler_v3.py /NewLogs --no-ai
```

### 6. View the reports

```
py .\Main\LogCrawler_v3.py /Report
```

Run every command from the repository root (the folder containing `Main`). Paths inside the scripts are resolved relative to the project directory, so the shell's working directory does not affect where logs and reports are found, but the commands above assume you start in the root.

## Workflow

1. Export or convert IDS, firewall, or web-server events into JSONL files in `Logs/new_logs`. Write one JSON object per line and finish writing each file before the scheduled run starts.
2. Name files `log_<number>.jsonl`, for example `log_6.jsonl`. The crawler scans files beginning with `log_` and ending with `.jsonl`; numbered names are processed in numeric order.
3. Run the crawler with `/NewLogs`. Each log is analyzed, sent to the AI with the analyzer's facts, and a report named `log_<number>_report.txt` is written to `Reports`.
4. After a successful analysis and report write, the input file is moved to `Logs/old_logs`. If that archive filename already exists, the archived copy receives a `_dupe_rename_<number>` suffix.

## Project Layout

```
LogCrawler/
|-- README.md
|-- LICENSE
|-- requirements.txt
|-- Main/
|   |-- LogCrawler_v3.py     # Workflow coordinator and CLI
|   |-- LogAnalyzer_v2.py    # Deterministic log analysis
|   `-- AIReporter_v1.py     # AI report generation
|-- Logs/
|   |-- new_logs/    # Pending JSONL input (sanitized samples included)
|   `-- old_logs/    # Processed input archive (created when the crawler runs)
`-- Reports/         # Generated text reports (created when the crawler runs)
```

`Logs/old_logs` and `Reports` are created automatically as needed.

## Commands

| Command | What it does |
|---|---|
| `/NewLogs` | Analyzes eligible logs in `Logs/new_logs`, writes AI reports, archives processed logs |
| `/NewLogs --no-ai` | Same, but writes facts-only reports without contacting the AI server |
| `/Report` | Prints the saved reports in the terminal |
| `/Help` | Prints the command summary |

## AI Configuration

AI settings are read from environment variables:

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `SUSHI_API_KEY` | Yes | none | Your personal API key from the Sushi server (Settings > Account > API Keys) |
| `SUSHI_MODEL` | No | `gpt-oss:latest` | Model used for analysis |
| `SUSHI_BASE_URL` | No | `http://sushi.it.ilstu.edu:8080` | AI server address (any OpenAI-compatible endpoint) |

`gpt-oss:latest` was chosen after testing because it read a sample log about 20 times faster than `llama3.3:latest` while producing correct results.

If the key is missing, the server is unreachable (for example, off the ISU network), or the request times out, the crawler saves the facts-only report with a note explaining why and continues with the next log.

## Report Format

AI reports contain:

1. **Header:** model used, generation time, and token counts
2. **Executive Summary:** overall risk level and a short description of what happened
3. **Findings:** one block per suspicious activity, most severe first, with severity, involved IPs or users, time range, cited evidence, and impact
4. **Recommended Actions:** specific steps tied to the findings
5. **Limitations:** what could not be determined from the data
6. **Appendix: Analyzer Facts:** the deterministic statistics and detection signals, for verifying the AI's claims

Logs larger than about 300,000 characters (roughly 1,500 lines) are truncated before they are sent to the AI. The report header notes the truncation, and the analyzer facts still cover the full file.

## Schedule a Batch Run

In Windows Task Scheduler, create a task with an action that runs the installed Python executable and passes these arguments (adjust the path to where you placed the project):

```
"C:\LogCrawler\Main\LogCrawler_v3.py" /NewLogs
```

Set the task's **Start in** directory to the project folder (for example `C:\LogCrawler`) if desired. Choose a schedule that allows the log source to finish writing its files before the task starts.

> **Note:** Scheduled tasks do not see keys set with `$env:` in a PowerShell window. Save `SUSHI_API_KEY` permanently (see Quick Start step 3) and make sure the machine is on the ISU network when the task runs; otherwise reports fall back to facts only.

## Expected Log Format

Each nonblank line must contain one JSON object. The analyzer recognizes these fields:

| Field | Description |
|---|---|
| `timestamp` | Event timestamp, preferably normalized ISO 8601 |
| `source_ip` | Client or source IP address |
| `user_agent` | Request user-agent string |
| `endpoint` | Requested path or endpoint |
| `method` | HTTP method |
| `status_code` | HTTP response status |
| `username` | Associated username, when available |
| `response_time` | Response time in milliseconds |
| `request_count_per_second` | Optional supplied rate used by one detection signal |

The first eight fields are checked for omissions. Missing fields generate warnings, but the record is still analyzed. Malformed JSON lines and JSON values that are not objects are counted as parse errors; other valid records in the file are still analyzed.

Example:

```json
{"timestamp":"2026-09-17T09:00:00Z","source_ip":"203.0.113.83","user_agent":"Chrome/128","endpoint":"/profile","method":"GET","status_code":200,"username":"emma","response_time":44}
```

## Detection: Analyzer vs. AI

The analyzer flags two deterministic signals:
- A source IP responsible for at least half of valid records, with a minimum of 20 records.
- An input-reported `request_count_per_second` of at least 100. This value is read from the log; the analyzer does not calculate request rates from timestamps.

The AI reviews the full log for broader patterns, such as password spraying, brute force, IDOR or ID enumeration, path scanning, unusual user agents, and suspicious status-code patterns, and cites the lines that support each finding.

AI findings can be wrong or incomplete. Treat them as leads for investigation, verify them against the appendix and the raw log, and do not treat this tool as a substitute for a production IDS, incident-response process, or security review.

Reports use the input log number in their filename. Use a unique number for each log if you need to retain every report; processing another `log_<number>.jsonl` will overwrite an existing report with the same filename.

## Analyze a Single File

`LogAnalyzer_v2.py` can also be run independently. This analyzes and prints selected query results; it does not use AI, archive the file, or generate the crawler's text report.

```
py .\Main\LogAnalyzer_v2.py --file .\Logs\new_logs\log_1.jsonl --topips 10 --allcodes
```

Additional query options include `--ip`, `--timestamp`, `--action`, `--status`, `--topcodes`, and `--combo ACTION STATUS N`. Run the script with `--help` to see their arguments.

## Sample Data and Privacy

- Use only sanitized sample logs in this public repository. Do not commit logs containing real IP addresses, usernames, tokens, or other sensitive data. Keep operational logs local.
- AI reports send log contents to the configured AI server. The default is ISU's on-premises Sushi server, so data stays on the university network. Do not point `SUSHI_BASE_URL` at an outside service when working with real evidence.
- Never commit your API key.

## License

This project is distributed under the MIT License. See LICENSE.
