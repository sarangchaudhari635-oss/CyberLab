# Autonomous AI Cybersecurity Research Factory

A laptop-based platform for **autonomous CTF / war-game solving** and **authorized vulnerability research** against deliberately provisioned lab targets. It runs on Windows 11 with WSL2 and Docker, and is designed so that dedicated compute hosts, Proxmox and Lutus can be added later without a rebuild.

Project name: `cyber-platform`

> **Project status.** This README is the specification and design of the system. Only the components marked **Existing** in [Current state](#3-current-state) are reported as built. Everything else is **Planned**. Nothing here has been verified against the source code or the live machine.

---

## Contents

1. [Vision and goals](#1-vision-and-goals)
2. [Development environment](#2-development-environment)
3. [Current state](#3-current-state)
4. [System architecture](#4-system-architecture)
5. [Isolation and security boundaries](#5-isolation-and-security-boundaries)
6. [Resource-aware infrastructure](#6-resource-aware-infrastructure)
7. [AI agent and inference layer](#7-ai-agent-and-inference-layer)
8. [Knowledge architecture](#8-knowledge-architecture-obsidian--git)
9. [n8n workflow engine](#9-n8n-deterministic-workflow-engine)
10. [Local AI agent bridge](#10-local-ai-agent-bridge)
11. [Autonomous execution](#11-autonomous-execution-the-infinite-worker)
12. [CTF Factory](#12-ctf-factory)
13. [Vulnerability Research Factory](#13-vulnerability-research-factory)
14. [Execution profiles](#14-execution-profiles-operator-enclaves)
15. [Cyber range](#15-cyber-range)
16. [Dashboard, telemetry and alerts](#16-dashboard-telemetry-and-alerts)
17. [Networking and Tailscale](#17-networking-and-tailscale)
18. [Security requirements](#18-security-requirements)
19. [Roadmap](#19-implementation-roadmap)
20. [Development rules](#20-development-rules)
21. [First task: assessment](#21-first-task-laptop-and-project-assessment)
22. [Risks and dependencies](#22-risks-and-dependencies)
23. [Glossary](#23-glossary)

---

## 1. Vision and goals

This is **not** an ordinary CTF solver. It has two equally important autonomous capabilities:

1. **Autonomous CTF and war-game solving.**
2. **Authorized vulnerability research** against deliberately provisioned lab targets.

Supporting infrastructure:

- AI agents
- Deterministic workflows
- Persistent knowledge
- Cyber ranges
- Research automation
- Telemetry and dashboards
- Long-running task orchestration

**Guiding principle:** adapt the reference architecture intelligently to the available hardware. Do not copy its original hardware configuration blindly.

---

## 2. Development environment

| Item | Value |
|---|---|
| Primary OS | Windows 11 |
| Linux environment | WSL2, Ubuntu 24.04 |
| Language | Python 3.12 |
| Containers | Docker Desktop |
| API framework | FastAPI |
| Database | SQLite |
| Worker | Existing isolated Docker worker |
| IDE | Antigravity |
| RAM | About 24 GB physical, from an earlier check. **Must be re-verified.** |

---

## 3. Current state

### Existing components

| Component | Purpose |
|---|---|
| FastAPI task orchestrator | Accepts and coordinates tasks |
| SQLite task database | Persists tasks and events |
| Worker authentication | Only trusted workers may take tasks |
| Task leases and heartbeat | Tracks which worker owns a task and whether it is alive |
| Crash recovery | Recovers tasks after a failure |
| Restricted host-side Docker adapter | Limits what can be asked of Docker |
| Isolated CTF worker | Runs analysis in a container |
| Challenge intake and workspace management | Registers challenges and prepares workspaces |
| Secure archive extraction | Safely unpacks challenge archives |
| Static CTF analysis engine | Analyses files without executing them |
| Analysis artifact storage | Stores analysis output |
| Automated tests | Regression coverage |

### Source files

```text
cyber-platform/
└── orchestrator/
    ├── app/
    │   ├── main.py            # API entry point
    │   └── database.py        # Database layer
    ├── worker_controller.py   # Worker control
    ├── docker_adapter.py      # Restricted Docker access
    ├── challenge_intake.py    # Challenge registration
    ├── analysis_store.py      # Artifact storage
    └── tests/                 # Automated tests
```

The "purpose" descriptions above are inferred from component and file names and should be confirmed against the code.

### ⚠️ Two project copies

- The **latest implementation** is in the OneDrive Desktop project directory.
- The **running WSL API and Docker worker** have historically used an **older WSL-native copy**.

**Do not assume these are synchronized.** Identify the source of truth before modifying anything.

---

## 4. System architecture

This is a **logical** architecture. Not every component needs to run at the same time: only the services needed for a task are started.

```mermaid
flowchart TB
    subgraph WIN["Windows 11 laptop"]
        USER["User"]
        IDE["Antigravity IDE"]
        subgraph WSL["WSL2 Ubuntu 24.04 (trusted)"]
            DASH["Local dashboard"]
            ORCH["Main orchestrator (FastAPI)"]
            AUTH["Authorization and scope validation"]
            DB[("SQLite")]
            AGENTS["AI agent adapter layer"]
            BRIDGE["Local agent bridge"]
            N8N["n8n (optional)"]
            ADAPT["Restricted Docker adapter"]
            KB[("AI Ecosystem vault (Obsidian + Git)")]
        end
        subgraph DOCKER["Docker (untrusted execution)"]
            CTF["CTF worker"]
            RES["Research worker"]
            LABS["Target labs"]
        end
    end

    USER --> DASH
    USER --> IDE
    DASH --> ORCH
    N8N --> BRIDGE
    BRIDGE --> ORCH
    ORCH --> AUTH
    ORCH --> DB
    ORCH --> AGENTS
    ORCH --> KB
    ORCH --> ADAPT
    ADAPT --> CTF
    ADAPT --> RES
    ADAPT --> LABS
    RES -->|"isolated network"| LABS
```

### Component responsibilities

| Layer | Component | Responsibility | Trust |
|---|---|---|---|
| Control | Orchestrator | Task state, queues, scheduling | Trusted |
| Control | Authorization | Deny-by-default scope checks | Trusted |
| Control | Docker adapter | Allowlisted container operations only | Trusted |
| Reasoning | AI agents | Propose analysis, hypotheses and plans | **Not an enforcement point** |
| Automation | n8n | Deterministic workflows, no AI reasoning | Trusted, limited |
| Integration | Agent bridge | Validated, allowlisted requests | Trusted |
| Execution | CTF worker | CTF analysis | Untrusted |
| Execution | Research worker | Lab research and testing | Untrusted |
| Execution | Target labs | Vulnerable applications | Untrusted |
| Storage | SQLite | Tasks, events, state | Trusted |
| Storage | AI Ecosystem | Human and agent readable knowledge | Trusted; agent input must be validated |

> Placing the control components inside WSL2 is a design assumption. The host controller must stay separate from untrusted worker execution.

---

## 5. Isolation and security boundaries

The reference architecture uses a dedicated GPD Pocket 2 running Linux Mint as its compute host. That machine is not available, so isolation is adapted to the laptop.

1. WSL2 Ubuntu is the Linux development and orchestration environment.
2. Docker provides isolated execution environments.
3. The Windows filesystem is not freely accessible to autonomous agents.
4. Agents never get unrestricted Windows host access.
5. Use dedicated workspaces and explicit filesystem mounts.
6. Keep secrets outside agent-accessible directories.
7. Use non-root containers wherever possible.
8. Use read-only filesystems and drop Linux capabilities wherever practical.
9. Segment networks between CTF workers, research workers and target applications.
10. Provide a global stop mechanism for autonomous execution.

**Not acceptable:** running every agent inside WSL with unrestricted shell access.

The host controller is trusted infrastructure, separate from untrusted worker execution. A future dedicated Linux compute host must be able to replace or supplement the laptop without major architectural changes.

```mermaid
flowchart LR
    subgraph T["Trusted zone"]
        C["Controller, authorization, secrets"]
    end
    subgraph N1["CTF network"]
        W1["CTF worker"]
    end
    subgraph N2["Research network (internal)"]
        W2["Research worker"]
        L["Target lab"]
    end
    C -->|"allowlisted operations"| W1
    C -->|"allowlisted operations"| W2
    W2 --> L
```

---

## 6. Resource-aware infrastructure

### Inspect before configuring

- CPU cores and logical processors
- Available RAM
- Free disk space
- Docker memory and CPU limits
- WSL2 resource limits
- Virtualization capabilities
- Existing running services

Then create a resource budget.

### Execution strategy

| Component | Strategy |
|---|---|
| Orchestrator | Lightweight, persistent |
| SQLite | Persistent local storage |
| CTF worker | On demand |
| Research worker | On demand |
| n8n | Optional persistent service |
| Target labs | On demand |
| Dashboard | Lightweight |
| AI agents | Controlled concurrent execution |
| Knowledge indexing | Background, resource-limited |
| Large VM environments | Optional, manually started |

### Configurable limits

Values are set after the hardware assessment.

| Limit | Value |
|---|---|
| Maximum active agents | TBD |
| Maximum Docker workers | TBD |
| Maximum active lab targets | TBD |
| CPU allocation | TBD |
| Memory allocation | TBD |
| Task execution time | TBD |
| Disk usage | TBD |
| Artifact size | TBD |
| Agent iteration count | TBD |

The initial configuration prioritizes **stability over maximum concurrency**.

---

## 7. AI agent and inference layer

The reference architecture uses Codex and continuous goal execution. This environment uses Antigravity. The system must **not** be hard-coded to any single AI provider or IDE.

### Supported targets (current and future)

- OpenAI models
- Codex, where supported
- Other compatible AI coding agents
- Local inference engines, where hardware permits

### Requirements

1. Separate model reasoning from task execution.
2. Define structured task inputs and outputs.
3. Maintain persistent task state.
4. Support resumable execution.
5. Track model usage and execution duration where available.
6. Support configurable reasoning and execution budgets.
7. Preserve logs and intermediate results.
8. Support human approval checkpoints.
9. Allow multiple specialized agents to work on different tasks.
10. Do not assume an IDE subscription provides an unrestricted programmatic API.

### Constraints

- Do not automate Antigravity's graphical interface as a substitute for a supported integration.
- Do not invent undocumented APIs or experimental settings.
- If a provider has no supported interface, document the limitation and leave an adapter boundary.

```mermaid
flowchart LR
    T["Structured task input"] --> A["Agent adapter"]
    A --> P1["OpenAI / Codex"]
    A --> P2["Other coding agents"]
    A --> P3["Local inference"]
    A --> O["Structured output"]
    O --> V["Deterministic validation"]
    V --> E["Execution (allowlisted)"]
```

---

## 8. Knowledge architecture (Obsidian + Git)

A root workspace named **`AI Ecosystem`** serves three roles: Obsidian vault, Git repository and persistent knowledge base.

### Directory structure

```text
AI Ecosystem/
├── Control Planes/
├── AI Ecosystem/
├── History/
├── Knowledge/
├── Devices/
├── Projects/
├── CTF Research/
├── Vulnerability Research/
├── Reports/
├── Workflows/
├── Skills/
└── Evidence/
```

### Rules

- Readable directory names with spaces.
- Markdown for human-readable research records.
- YAML frontmatter for structured metadata where useful.
- Links between targets, hypotheses, findings and reports.
- Store CTF writeups and verified solutions.
- Store vulnerability research notes and reproduction procedures.
- Record agent execution summaries.
- Keep large binary artifacts outside Markdown notes.
- Use Git for change history.
- **Never commit credentials, tokens or sensitive lab secrets.**
- Do not automatically delete execution history.
- Retention policies are configurable features.
- Usable by both humans and AI agents.

### Example note (proposed convention)

```markdown
---
type: hypothesis
id: HYP-0001
target: "[[TGT-0001]]"
category: path-traversal
state: proposed
confidence: low
created: 2026-12-28
---

## Rationale
## Test plan
## Evidence
## Result
```

### Knowledge links

```mermaid
flowchart LR
    Lab --> Target --> Hypothesis --> TestPlan["Test plan"] --> Evidence --> Finding --> Report
    Challenge --> Analysis --> Flag["Verified flag"] --> Writeup --> Knowledge
```

---

## 9. n8n deterministic workflow engine

n8n is an **optional** self-hosted local service. It runs deterministic workflows and does **no AI reasoning**. The core platform must keep working when n8n is stopped.

### Potential workflows

- New CTF challenge registration
- Analysis task scheduling
- Research task scheduling
- Long-running task monitoring
- Agent completion notifications
- Report generation
- Knowledge-base updates
- Periodic maintenance
- Lab startup and shutdown
- Scheduled research summaries

### Requirements

1. Version-controlled JSON workflow exports.
2. n8n credential management.
3. No raw API credentials exposed to AI agents.
4. Workflow execution kept separate from reasoning.
5. Authenticated internal communication.
6. Retry and error handling.
7. Idempotent workflows wherever possible.
8. Recorded execution history.

---

## 10. Local AI agent bridge

A secure bridge between n8n and the AI orchestration system.

```mermaid
sequenceDiagram
    participant N as n8n
    participant B as Agent bridge
    participant Z as Authorization
    participant K as Knowledge base
    participant A as Approved agent
    participant H as History

    N->>B: Structured request
    B->>B: Validate task type
    B->>Z: Check permissions
    alt Denied
        Z-->>B: Deny
        B->>H: Record refusal
        B-->>N: Error
    else Allowed
        Z-->>B: Allow
        B->>K: Retrieve relevant knowledge
        B->>A: Dispatch task
        A-->>B: Structured result
        B->>H: Record execution
        B-->>N: Structured result
    end
```

**Hard rules**

- Never expose an unrestricted host shell endpoint.
- Never let an agent choose arbitrary Docker containers or mounts.
- Never let an agent bypass central authorization.
- Use an explicit allowlist of operations.

---

## 11. Autonomous execution (the Infinite Worker)

The name refers to long-running work through sequential objective queues. **No process is actually infinite.** Loops are bounded and continue only while objectives remain and all safety conditions hold.

### Features

- Persistent objective queues
- Task dependencies
- Retry policies
- Execution budgets
- Completion criteria
- Checkpoints
- Crash recovery
- Maximum iteration limits
- Human intervention when blocked
- Global kill switch

An agent must **never declare success** without checking objective-specific evidence.

```mermaid
flowchart TD
    S["Take next objective"] --> K{"Kill switch on?"}
    K -->|Yes| STOP["Stop and save checkpoint"]
    K -->|No| B{"Budget and iteration limit OK?"}
    B -->|No| H["Block and ask human"]
    B -->|Yes| P{"Authorized and approved?"}
    P -->|No| H
    P -->|Yes| X["Execute bounded task"]
    X --> C["Save checkpoint"]
    C --> E{"Completion evidence verified?"}
    E -->|Yes| D["Mark complete"]
    E -->|No| R{"Retry allowed?"}
    R -->|Yes| K
    R -->|No| H
    D --> M{"Objectives remaining?"}
    M -->|Yes| S
    M -->|No| END["Finish"]
```

---

## 12. CTF Factory

Extends the existing static analysis engine. Existing functionality is not rebuilt.

### Workflow

```mermaid
flowchart TD
    A["Challenge intake"] --> B["File analysis"]
    B --> C["Hypothesis generation"]
    C --> D["Analysis task"]
    D --> E["Result evaluation"]
    E -->|"needs more work"| F["Next analysis task"]
    F --> D
    E -->|"solution found"| G["Candidate solution"]
    G --> H["Flag verification"]
    H -->|"failed"| C
    H -->|"verified"| I["Writeup generation"]
    I --> J["Knowledge extraction"]
```

### Target capabilities

- Challenge registration
- File and archive inspection
- Static analysis
- Cryptography analysis
- Reverse engineering
- Forensics
- Web challenge analysis
- Network capture analysis
- AI hypothesis generation
- Specialized analysis agents
- Candidate flag extraction
- Flag format verification
- Writeup generation
- Knowledge-base extraction

A flag that only matches the expected **format** is still a candidate. Where possible, confirm it against the challenge itself.

### Execution safety

- Never execute untrusted challenge binaries on the host.
- Running challenge-provided code requires a separate, isolated and explicitly authorized execution profile.

---

## 13. Vulnerability Research Factory

Researches **deliberately provisioned and explicitly authorized** software only. Examples: PaperCut, CrushFTP, custom vulnerable applications and other authorized lab software.

### Workflow

```mermaid
flowchart TD
    A["Lab selection"] --> B["Target inventory"]
    B --> C["Software identification"]
    C --> D["Hypothesis generation"]
    D --> E["Test planning"]
    E --> F{"Within scope?"}
    F -->|No| X["Reject and audit"]
    F -->|Yes| G{"Approval required?"}
    G -->|Yes| H{"Human approves?"}
    H -->|No| X
    H -->|Yes| I["Controlled verification"]
    G -->|No| I
    I --> J["Evidence collection"]
    J --> K["Finding evaluation"]
    K --> L["Report generation"]
```

### Research process

1. Register the lab.
2. Register the target.
3. Record product and version.
4. Gather permitted service information.
5. Identify relevant application functionality.
6. Generate atomic vulnerability hypotheses.
7. Assign confidence and rationale.
8. Create test plans.
9. Validate the test plan against scope.
10. Request approval where required.
11. Execute bounded verification tests.
12. Capture evidence.
13. Evaluate whether the hypothesis is supported.
14. Generate a technical report.
15. Save reproducible research information.

### Hypothesis categories

RCE, SSRF, Arbitrary File Read, Arbitrary File Upload, Authentication Bypass, Authorization Bypass, Path Traversal, Information Disclosure, Other.

### Hypothesis states

A hypothesis **never** automatically becomes a confirmed vulnerability. The seven states come from the specification; the transitions below are a proposed design.

```mermaid
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Planned
    Planned --> Approved
    Planned --> Rejected
    Approved --> Tested
    Tested --> Confirmed
    Tested --> Rejected
    Tested --> Inconclusive
    Inconclusive --> Planned
    Confirmed --> [*]
    Rejected --> [*]
```

---

## 14. Execution profiles (operator enclaves)

The two profiles do **not** have identical permissions.

| CTF profile | Vulnerability research profile |
|---|---|
| Static file analysis | Target-specific research |
| Archive inspection | Service and application inspection |
| Binary metadata analysis | Controlled HTTP testing |
| Cryptographic analysis | Test-plan execution |
| Forensic analysis | Evidence capture |
| Controlled challenge execution, only when explicitly authorized | Reproduction and validation |

For both:

- No unrestricted access to the host or other Docker containers.
- No Docker socket access.
- Fixed, allowlisted operations instead of AI-generated shell commands.

---

## 15. Cyber range

The reference architecture uses Proxmox VE, Lutus, multiple VMs, Kali operator environments, FlareVM reverse-engineering environments and vulnerable enterprise applications. No dedicated Proxmox server is available.

### Initial implementation

- Docker-based vulnerable application labs
- Dedicated research worker containers
- Isolated internal Docker networks
- Temporary lab workspaces
- Explicit target registration
- Lab startup and shutdown controls

Lightweight VM integration is an optional future capability.

### Future integration

- Proxmox API
- Lutus automation
- Remote Linux compute hosts
- Windows research VMs
- Kali Linux operator environments
- FlareVM analysis environments

Proxmox and Lutus are **not** mandatory. A full cyber range is not claimed until it is deployed and verified.

---

## 16. Dashboard, telemetry and alerts

A local HTTP dashboard showing:

| Operations | Research | Records |
|---|---|---|
| Active tasks | Lab status | Generated reports |
| Queued objectives | Registered targets | Execution transcripts |
| Running agents | Research hypotheses | Evidence references |
| Worker health | Findings | Approval requests |
| Resource usage | CTF results | |

**Notifications** (Slack, optional): task completion, agent failure, approval required, new confirmed finding, lab failure, resource-limit events.

The dashboard must not expose sensitive secrets or offer unrestricted execution controls.

---

## 17. Networking and Tailscale

- The initial system works entirely on the laptop with no public internet exposure.
- Internal services bind to localhost or private Docker networks wherever possible.
- Tailscale is an optional future extension linking the laptop, a Linux compute host, a Proxmox server and other authorized devices.
- **Never** expose the orchestrator, Docker API, n8n or agent bridge directly to the public internet.
- Any later remote access requires authentication and network restrictions.

Hosted AI models, if used, require outbound access from the controller. Workers do not need that access.

---

## 18. Security requirements

All are **mandatory**.

**Authorization**
- [ ] Deny-by-default authorization
- [ ] Explicit lab and target registration
- [ ] Centralized scope validation
- [ ] Separate CTF and research permissions
- [ ] Human approval for intrusive tests

**Containment**
- [ ] No unrestricted shell execution
- [ ] No unrestricted host filesystem access
- [ ] No Docker socket exposure to workers
- [ ] No arbitrary container selection by agents

**Conduct**
- [ ] No uncontrolled network scanning
- [ ] No testing outside authorized scope
- [ ] No persistence or stealth functionality
- [ ] No credential theft
- [ ] No destructive exploitation

**Operations**
- [ ] Execution timeouts
- [ ] Output and artifact size limits
- [ ] Resource budgets
- [ ] Audit logs
- [ ] Global kill switch

The AI model is **never** the sole enforcement mechanism. All security-critical decisions are implemented in deterministic application code.

---

## 19. Implementation roadmap

Only the milestone that is **explicitly authorized** gets implemented. No jumping ahead.

| # | Milestone | Deliverables |
|---|---|---|
| 1 | Laptop infrastructure assessment | Hardware inventory, WSL2 and Docker inspection, disk and memory budget, project directory reconciliation, architecture diagram |
| 2 | Persistent knowledge infrastructure | AI Ecosystem directory, Obsidian compatibility, Git setup, metadata conventions, storage interfaces |
| 3 | Lab and target management | Lab registry, target inventory, authorization scopes, approval workflow, audit logging |
| 4 | Vulnerability research foundation | Hypothesis engine, test-plan representation, research state machine, evidence management |
| 5 | Resource-aware agent orchestration | Agent adapters, bounded loops, task queues, checkpoints, resource budgets |
| 6 | n8n integration | Workflow definitions, credential management, internal bridge, notifications |
| 7 | Local cyber range | Docker lab templates, isolated target networks, lab lifecycle, research worker integration |
| 8 | Research verification engine | Bounded test execution, approval enforcement, evidence collection, finding validation, technical reports |
| 9 | Dashboard and telemetry | Task visibility, agent status, lab inventory, findings, logs and alerts |
| 10 | Advanced integrations | Tailscale, Proxmox, Lutus, remote compute, more AI providers, reverse-engineering environments |

```mermaid
flowchart LR
    M1 --> M2 --> M3 --> M4 --> M5 --> M6 --> M7 --> M8 --> M9 --> M10
```

---

## 20. Development rules

### Before modifying any code

1. Inspect the current source tree.
2. Inspect the existing architecture.
3. Inspect the database schema.
4. Inspect Docker configuration.
5. Inspect existing tests.
6. Identify completed and incomplete functionality.
7. Identify duplicate project copies.
8. Identify potential breaking changes.

### While developing

- Preserve all working functionality.
- Do not replace existing modules just because another design is easier.
- Use backward-compatible database migrations.
- Do not delete databases, tasks, events, challenge files or evidence.
- Create backups before risky changes.
- Do not silently modify Docker network isolation.
- Do not install unnecessary dependencies.
- Check resources before starting multiple heavy services.
- Run automated tests after each milestone.

### Reporting status

Always distinguish between:

| Status | Meaning |
|---|---|
| Implemented, not verified | Code exists but has not been proven |
| Unit tests passed | Isolated logic works |
| Integration tests passed | Components work together |
| Live infrastructure verified | Works on the real machine |

Never claim something works just because code was generated.

---

## 21. First task: laptop and project assessment

Do **not** start all milestones at once. First produce:

1. Current project architecture
2. Hardware and resource assessment
3. Existing Docker architecture
4. Existing database and API state
5. Project directory synchronization status
6. What can run locally
7. What requires external infrastructure
8. What should be replaced from the reference architecture
9. What should remain exactly as designed
10. A resource-aware target architecture
11. A revised milestone roadmap
12. Risks and dependencies

Then propose the first implementation milestone and **wait for approval** before major architectural changes.

### Preliminary local / external split

To be confirmed by the assessment.

| Likely local | Needs external infrastructure or a service |
|---|---|
| Orchestrator, SQLite, dashboard | Proxmox and Lutus ranges |
| CTF and research workers | Hosted AI model APIs |
| Small Docker labs | Slack notifications |
| n8n, knowledge vault | Large multi-VM enterprise labs |

### Preliminary reference adaptations

| Reference | Laptop adaptation |
|---|---|
| GPD Pocket 2 (Linux Mint) compute host | WSL2 + Docker |
| Proxmox VE + Lutus | Docker labs with internal networks |
| Kali operator VM | Research worker container |
| FlareVM | Deferred, optional |
| Codex only | Provider-neutral adapter layer |
| Self-hosted n8n | Kept, as optional |
| Obsidian + Git knowledge base | Kept |

---

## 22. Risks and dependencies

These are design risks to check, not findings from the machine.

| Risk | Why it matters | Mitigation |
|---|---|---|
| Diverging project copies | Changes may land in stale code | Reconcile before editing; keep one Git source of truth |
| OneDrive sync of code, Git or SQLite | Sync can conflict with or corrupt active files | Keep the working copy and database in the WSL filesystem |
| Limited RAM, CPU and disk | Concurrent agents and labs can exhaust the laptop | Enforce limits; start services on demand |
| Containers share a kernel | Weaker isolation than a separate machine | Hardened containers; use a VM for hostile binaries |
| Prompt injection from challenge files or targets | Agents read untrusted content | Deterministic authorization; allowlisted operations |
| AI provider access | An IDE subscription may not include an API | Adapter boundary; document limitations |
| Secrets leaking into Git | History is hard to clean | Ignore rules, secret scanning, secrets outside the vault |
| False positive findings | Wrong reports | Evidence required before confirmation |

**Dependencies:** Windows 11, WSL2, Docker Desktop, Python 3.12, Git, Obsidian, and optionally n8n, Slack, Tailscale and an AI provider with a supported interface.

---

## 23. Glossary

| Term | Meaning |
|---|---|
| CTF | Capture The Flag security challenge |
| Flag | String proving a challenge was solved |
| Orchestrator | Trusted service that manages tasks and state |
| Worker | Isolated container that performs a task |
| Lab | Deliberately provisioned environment for testing |
| Target | A registered application or service inside a lab |
| Scope | What is explicitly permitted to be tested |
| Hypothesis | An unproven idea about a possible vulnerability |
| Finding | A hypothesis evaluated against evidence |
| Lease / heartbeat | Task ownership and worker liveness signals |
| Kill switch | Control that stops all autonomous execution |
| RCE | Remote Code Execution |
| SSRF | Server-Side Request Forgery |

---

**Final objective:** a complete laptop-based Autonomous AI Cybersecurity Research and CTF Factory that preserves the capabilities and philosophy of the reference architecture, adapted to real hardware, and ready to integrate dedicated compute hosts, Proxmox, Lutus and more infrastructure later without a rebuild.