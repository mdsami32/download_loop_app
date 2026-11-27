Download Loop

Approval-gated file downloader and safe archive extractor with a web UI, webhook trigger, and standalone Python CLI—all in a single zero-dependency Python file.

Features

Side-effect-free planning: Validates HTTP/HTTPS URLs and absolute destination directories, showing the normalized URL, inferred filename, archive extraction directory, informational curl command, overwrite policy, and safety notes before anything touches disk.

Approval token boundary: Short-lived in-memory plans cannot execute without both the matching plan_id and approved: true.

Safe stdlib download engine: Streams via Python's standard library (no shell execution) into a temporary file, honors Content-Disposition filenames, commits atomically after completion, and protects existing files unless overwrite is explicitly enabled.

Archive safety layer: Detects ZIP, TAR, TAR.GZ, TGZ, TAR.BZ2, TBZ2, TAR.XZ, and TXZ by filename and Content-Type, inspecting every member to block absolute paths, parent-directory traversal (..), symlinks, hard links, device files, and unsupported TAR entries before extracting into a named subfolder.

Three entry points, one safety engine: Browser UI, webhook trigger (POST /api/trigger or POST /webhook), and standalone CLI.

Requirements

Python 3.9+ (no external packages required)

Quick Start

Web UI & Webhook Trigger Server

python3 download_loop_app.py


Open http://127.0.0.1:8080 in your browser, enter a download URL and an absolute destination directory (for example /tmp/download-loop-app-smoke), click Generate plan, review the plan, check the approval box, and click Approve and execute.

Custom host, port, or plan TTL:

python3 download_loop_app.py serve --host 127.0.0.1 --port 8080 --plan-ttl 900


Webhook Trigger

curl -X POST http://127.0.0.1:8080/api/trigger \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com/archive.zip","directory":"/tmp/downloads"}'


The webhook returns 202 Accepted and queues the plan in the browser UI's Session & Webhook Trigger Queue, waiting for explicit human approval.

Standalone CLI

# Interactive approval prompt
python3 download_loop_app.py run https://example.com/archive.zip /tmp/downloads

# Plan-only mode (JSON)
python3 download_loop_app.py run https://example.com/archive.zip /tmp/downloads --plan-only --json

# Non-interactive approved execution
python3 download_loop_app.py run https://example.com/archive.zip /tmp/downloads --approve
