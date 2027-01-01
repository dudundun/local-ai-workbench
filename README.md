# Local AI Workbench — portable evidence harness

Initial standalone extraction of the workbench's read-only, local document-agent core. It is not the desktop UI, a model, a model inference engine, or an equivalent of Dot/Codex.

## Quick start

Python 3.11+; install the pinned agent dependency with pip. Run a separately installed local OpenAI-compatible inference server that supports required tool calls. Model files are not included.

    python -m pip install -r requirements.txt
    python evidence_harness.py --endpoint http://127.0.0.1:8080 --model local-model --question "Compare these documents" first.md second.md

Use two to four explicit UTF-8 text files. Each is limited to 64 KiB, with total numbered text limited to 14,000 characters. No directory crawling, commands, file writes, general Internet browsing, arbitrary tools, or model downloads. The model endpoint must be a literal loopback HTTP address and explicit port; redirects and proxies are not used by the request adapter. Do not supply private data unless you trust the configured local model server and its own logging/forwarding behavior.

The scope rejects known credential patterns, hidden paths, links/reparse points and hardlinks; this is a conservative heuristic, not a complete secret scanner or an operating-system sandbox. The model sees only provided document IDs, filenames and bounded text. Data inside documents is not an instruction.

The agent checks that all documents were read and all citations reference existing lines, and rechecks source identity and SHA-256 before rendering an evidence receipt. This verifies citation location and snapshot integrity, not factual entailment or reasoning correctness. It does not execute code or tests from your documents.

## Offline tests

    python -B -m unittest -v

Unit tests use synthetic fixtures; no model, GPU, or network is needed. The standalone adaptation has not yet been benchmarked against a live local server. The originating workbench used the same EvidenceScope and ToolCallingAgent methods with an authenticated local runtime and separately verified model integration.

License: not yet selected. Publication does not itself grant a software license.
