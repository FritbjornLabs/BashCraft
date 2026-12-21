# BashCraft

**AI-Integrated IT Support & Autonomous CLI Carrier for FritShield Unity**

BashCraft is a modular plugin for [FritShield](https://fritbjornlabs.com/fritshield.html) that bridges locally running AI coding and operations harnesses—preferring **Antigravity CLI (`agy`)** with **OpenCode CLI** as fallback—directly into the **FritShield Unity HUD** and Hive Chat.

---

## Overview

Modern company networks require intelligent IT triage without sacrificing operational boundaries. BashCraft allows:
- **Autonomous CLI Carrier Switching**: Prefers Antigravity CLI (`agy`) as the primary AI IT consultant & coding carrier, falling back to OpenCode CLI or system Bash automatically.
- **Node & MobileMan Command Bridging**: Workstation nodes and mobile operators (via MobileMan) can request automated software updates, diagnostic probes, and maintenance scripts.
- **Integrated Remote Admin Intervention**: When automated AI recovery fails on a paired node, human operators can open an ephemeral, time-boxed (1–60m), key-only LAN SSH terminal or run an audited recovery command without physically walking to the machine — auto-resolving node LAN IPs / `.local` mDNS from the live Hive snapshot and logging every lifecycle event to a SHA-256 hash-chained audit ledger.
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
3. **Audit Ledger**: All incoming carrier commands, approvals, denials, and output captures are appended to the FritShield forensic ledger.

---

## License

Copyright (c) 2026 Fritbjorn Labs. All rights reserved.
Licensed under the Apache License, Version 2.0.
