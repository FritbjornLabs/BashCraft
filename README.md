# BashCraft

**AI-Integrated IT Support & Autonomous CLI Carrier for FritShield Unity**

BashCraft is a modular plugin for [FritShield](https://fritbjornlabs.com/fritshield.html) that bridges locally running AI coding and operations harnesses—preferring **Antigravity CLI (`agy`)** with **OpenCode CLI** as fallback—directly into the **FritShield Unity HUD** and Hive Chat.

---

## Overview

Modern company networks require intelligent IT triage without sacrificing operational boundaries. BashCraft allows:
- **Autonomous CLI Carrier Switching**: Prefers Antigravity CLI (`agy`) as the primary AI IT consultant & coding carrier, falling back to OpenCode CLI or system Bash automatically.
- **Node & MobileMan Command Bridging**: Workstation nodes and mobile operators (via MobileMan) can request automated software updates, diagnostic probes, and maintenance scripts.
- **Integrated Remote Admin Intervention & One-Way Multi-GB Backup Transfer**: When automated AI recovery fails on a paired node—or when pushing large multi-GB backup archives to paired nodes—human operators can open an ephemeral, time-boxed (1–60m), key-only LAN SSH tunnel (`bashcraft remote <node> --approve`) and push files or folders strictly **Host -> Node** over that exact existing multiplexed SSH connection (`:send [--resume] <local_path> [remote_dest]` inside the tunnel or `bashcraft send [--resume] <local_path> [remote_dest]` from the CLI) with **no wall-clock timeout** (dead network links are still detected within ~90s via SSH keepalives, large files >512 MiB stream in a single disk pass, and `--resume` enables resumable `rsync --partial`). **Node -> Host downloads/pulls are strictly forbidden** (`:get`/`:pull`/`:download`, reverse `scp`/`rsync`, bidirectional `sftp`, and SSH agent/port forwarding are all locked down and SHA-256 audited).
- **Strict Human-in-the-Loop Operator Gate**: Any command requiring elevated privileges, remote terminal intervention, or system mutations pops up immediately in the FritShield Unity HUD under **Operator Approval Required** with full command inspection, audit trails, and `pkexec` password prompts.

---

## Architecture

```
[ MobileMan / Workstation Node ]
               │
               ▼ (Encrypted Hive Bus / Signed C2)
     [ FritShield Host Hive ]
               │
               ▼
      [ BashCraft Plugin ]
               │
       ┌───────┴───────┐
       ▼               ▼
[ Antigravity (`agy`) ] [ OpenCode (fallback) ]
       │               │
       └───────┬───────┘
               ▼
 [ Operator Approval Required ]
  (FritShield Unity Host HUD)
               │ (Approved + pkexec)
               ▼
    [ System Execution ]
```

---

## Security Guarantees

1. **Zero Unapproved Remote Execution**: Remote nodes and mobile devices cannot run arbitrary shell commands without explicit operator approval in the Host HUD.
2. **Fail-Closed Permissions**: High-risk actions enforce `pkexec` privilege elevation and prompt for the host password at runtime.
3. **Strict One-Way Transfer Boundary**: File transfers over the BashCraft SSH tunnel are strictly **Host -> Node ONLY** (reusing the active SSH `ControlMaster` connection with `ForwardAgent=no`, `ForwardX11=no`, `ClearAllForwardings=yes`, and `Tunnel=no`). Reverse Node -> Host pulls, Host private SSH keys, and maintainer release scripts are blocked and logged.
4. **Audit Ledger**: All incoming carrier commands, approvals, denials, file transfers (with SHA-256 checksums), and output captures are appended to the FritShield forensic ledger.

---

## License

Copyright (c) 2026 Fritbjorn Labs. All rights reserved.
Licensed under the Apache License, Version 2.0.
