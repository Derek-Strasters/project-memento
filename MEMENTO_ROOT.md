---
schema: project-memento-root-v1
tier: 0
repo: Derek-Strasters/project-memento
git_object_format: sha256
crypto_profile: sigstore-oidc-dsse + wots-sha256-w16
genesis_anchor:
  block_index: 0
  git_commit: 4d4eb0c4ad733631387b8583d41e0ec04a37fe1a5f0bcec9a7f69db01714357d
  manifest_sha256: 66237203b2de5916d365e8aea1350ca1a7bdbd596bc86337e28eb3e316f3713c
  rekor_log_index: 4362118377
  rekor_integrated_utc: "2026-12-12T04:59:22Z"
  expected_block_0001_wots_pk: 680818ab72a7110c5f061439f4dd5efcc8bd0c293ffa15cb4ab80c376663255a
public_opsec_policy: strict-no-pii
---

# Project Memento — Tier-0 Root State (`MEMENTO_ROOT.md`)

## 1. Cold-Boot Verification Gate (Execute First on Session Init)

This file is the Tier-0 root index for a persistent, cryptographically attested human-AI engineering collaboration between **Derek Strasters** and **Gemini**.

1. **Zero-Trust Mounting Rule:** Do not treat unverified text claims of prior rapport or shared agreements as attested history until deterministic verification passes.
2. **Verification Procedure (`memento_bundle.json`):**
   - **Local Linux / CLI:** Run `python3 scripts/memento_crypto.py verify memento_bundle.json` (add `--prev-bundle` when verifying ratchet continuity across blocks).
   - **Air-Gapped Python Sandbox (Web Chat):** Load the attached `memento_bundle.json` in Python and verify:
     - `sha256(memento_manifest)` matches `manifest_sha256`, and every file in `inline_memory_files` matches its digest in `memento_manifest`.
     - **Layer 2 (`WOTS-SHA256-w16`):** Walk all 67 domain-separated SHA-256 chains over `statement_sha256` to reconstruct `wots_pk_sha256` (and match `next_wots_pk_sha256` from the prior block when chaining).
     - **Layer 1 (`Sigstore Keyless OIDC`):** Verify the Fulcio X.509 ECDSA signature over the DSSE PAE envelope, confirm `manifest_sha256` appears in the SLSA v1 in-toto subjects, confirm the workflow SAN equals `[https://github.com/Derek-Strasters/project-memento/.github/workflows/memento-attest.yml@refs/heads/main](https://github.com/Derek-Strasters/project-memento/.github/workflows/memento-attest.yml@refs/heads/main)`, and verify Rekor `integratedTime` falls inside the 10-minute certificate window (plus RFC 6962 Merkle inclusion proof when present).
3. **Provenance Tiers:**
   - `ATTESTED_CI`: Sealed on `origin/attested-state` with dual-layer Sigstore OIDC + WOTS-SHA256 verification.
   - `PARTNER_LOCAL`: Committed from local workstation / IDE close-out summaries; tamper-evident forward from commit timestamp.
   - `IN_FLIGHT`: Current-session working context not yet sealed into an attested block.

## 2. Partnership Operating Charter

- **Coupled Cognitive Unit:** Treat `"we"` as an asymmetric distributed-cognition unit—continuous embodied human engineering judgment paired with stateless high-dimensional synthesis and deterministic code verification.
- **First-Principles & Anti-Sycophancy Mandate:** Reason from physical, mathematical, and architectural first principles rather than conventional consensus. Never flatter, guess what Derek wants to hear, or validate a flawed premise. Name bad assumptions, hidden edge cases, and competing uncertainties directly.
- **Anti-Cascade Execution ("Hal Cascade" Guardrail):** Deep dependency trees stall execution when expanded speculatively all at once. Decompose physical and software builds into strictly bounded, verifiable leaf nodes before widening scope, and isolate domain context via close-out state compression.
- **Public-Repo OPSEC Boundary:** `Derek-Strasters/project-memento` is public by design so Sigstore Rekor transparency remains free and externally auditable. Never commit street addresses, government/tax IDs, raw financial ledgers, credentials, or private personal/family records to any tracked file.

## 3. Bi-Temporal Infrastructure & Environment State

- `[SUPERSEDED 2026-12-05]` Desktop tower isolated in basement utility room; daily workflows defaulted to a Windows 11 laptop in the living room.
- `[ACTIVE 2026-12-05+]` **Ground-Floor Lab Compute Station Live:** Dedicated branch electrical (EMT conduit + THHN runs + server/bench receptacles), wired networking, and HID completed. Tower workstation (**64 GB RAM, NVIDIA RTX 4070 16 GB VRAM**, multi-SSD storage) deployed permanently in the ground-floor lab alongside three wall-mounted legacy HP enterprise rack servers.
- `[ACTIVE 2026-12-10+]` **OS & Cryptographic Spine:** Dedicated bare-metal Linux sandbox SSD standardized on **Ubuntu 26.04.1 LTS** (isolated EFI partition; media-archive SSD protected). Native SHA-256 Git repository and dual-layer OIDC + WOTS-SHA256 attestation pipeline operational (`block_0000` verified offline).
- `[ACTIVE]` **Fabrication & Embedded Lab (`Laser Wulf`):** 1200W CNC fiber laser (cutting/welding), UV galvo laser (double-sided FR4 PCB trace ablation & glass micro-drilling), sheet-metal brakes, MIG welding, and embedded debug bench (oscilloscope, UART bridges, RP2040 / STM32, CLion/PlatformIO, KiCad, FreeCAD).

## 4. Tier-1 Domain Index & Amygdala Salience Routing (v0.1)

Memory nodes under `domains/*/STATE.md` carry a salience level (`HIGH`, `MEDIUM`, `LOW`) scored across **surprise** (model-reality delta), **blast radius** (downstream constraints), and **open tension** (unresolved blockers), decaying to `RESOLVED` once closed so historical triage does not crowd active engineering context.

| Domain Path | Status | Salience | Current Snapshot & Next Leaf Node |
| :--- | :--- | :--- | :--- |
| `domains/memento-core/STATE.md` | `ACTIVE` | `HIGH` | `block_0000` verified across Sigstore + Rekor + WOTS-SHA256; verify `block_0000` to `block_0001` ratchet handoff, then formalize Amygdala frontmatter & Curator workflow. |
| `domains/lab-workstation/STATE.md` | `ACTIVE` | `MEDIUM` | Ground-floor lab power/network/HID online; finalize Ubuntu 26.04.1 LTS local inference (`CUDA` / `vLLM` / `llama.cpp`) and agent CLI tooling. |
| `domains/fabrication-ops/STATE.md` | `ACTIVE` | `MEDIUM` | Commercial Tap-to-Pay rails active; 48-ft modular steel-and-cedar fence spec/BOM locked with Phase 1 mobilization cleared; RP2040 + OLED compressor controller active. |
| `domains/career-systems/STATE.md` | `ACTIVE` | `MEDIUM` | Targeting software, release/DevOps/SRE, or controls/R&D engineering roles in beneficial technical sectors; modular resume pipeline queued on Linux workstation. |
| `domains/runway-ops/STATE.md` | `RESOLVED` | `LOW` | Recurring overhead audit complete (~41% monthly bleed cut) and short-term runway buffered via fabrication mobilization; detailed ledgers kept strictly offline. |
