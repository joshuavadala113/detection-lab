# Detection Lab

A self-hosted detection engineering homelab built to simulate, detect, and investigate real-world threats across network and endpoint telemetry. The lab combines network security monitoring, endpoint detection, and custom Elastic SIEM rules mapped to the MITRE ATT&CK framework.

**10 documented detections. 8 unique ATT&CK techniques. 2 telemetry sources. 1 self-hosted SIEM.**

## Architecture

The lab uses a locally hosted, three-layer architecture that separates network sensing, log collection, and security analysis. Network and endpoint telemetry are collected independently and converge at a self-hosted Elasticsearch deployment.

```mermaid
flowchart TB
    subgraph NETWORK["NETWORK TELEMETRY — WSL2 / DOCKER"]
        direction TB
        TRAFFIC["Network Traffic"]
        SUR["Suricata IDS"]
        ZEEK["Zeek NSM"]
        NLOG["EVE JSON + Conn / DNS / HTTP / SSL Logs"]
        NAGENT["Elastic Agent — Docker"]

        TRAFFIC --> SUR
        TRAFFIC --> ZEEK
        SUR --> NLOG
        ZEEK --> NLOG
        NLOG --> NAGENT
    end

    subgraph ENDPOINT["ENDPOINT TELEMETRY — WINDOWS 11 VM"]
        direction TB
        SYS["Sysmon"]
        DEF["Elastic Defend"]
        WAGENT["Elastic Agent — Windows"]
        SYS --> WAGENT
        DEF --> WAGENT
    end

    subgraph SIEM["SELF-HOSTED SIEM — WSL2 / DOCKER"]
        direction TB
        ES[("Elasticsearch")]
        KIB["Kibana / Elastic Security"]
        RULES["KQL Detection Rules"]
        ALERTS["Security Alerts"]

        ES --> KIB
        KIB --> RULES
        RULES --> ALERTS
    end

    NAGENT -->|"Network logs"| ES
    WAGENT -->|"Endpoint events"| ES

    style NETWORK fill:#172554,stroke:#3B82F6,color:#FFFFFF
    style ENDPOINT fill:#312E81,stroke:#818CF8,color:#FFFFFF
    style SIEM fill:#14532D,stroke:#22C55E,color:#FFFFFF
```

### Architecture Overview

| Layer | Components | Responsibility |
|---|---|---|
| Sensor | Suricata + Zeek (Docker) | Inspect network traffic and generate security telemetry |
| Shipping | Elastic Agent (Docker) | Collect and forward network logs through Fleet-managed configuration |
| Endpoint | Sysmon + Elastic Defend | Generate Windows process, registry, and security telemetry |
| Analysis | Elasticsearch + Kibana (Docker) | Index events, execute KQL detection rules, and investigate alerts |

**Network telemetry:** Suricata generates EVE JSON alerts while Zeek produces connection, DNS, HTTP, and SSL metadata. Elastic Agent collects and forwards these logs to Elasticsearch.

**Endpoint telemetry:** A Windows 11 virtual machine running in VirtualBox generates endpoint events through Sysmon and Elastic Defend. Elastic Agent forwards this telemetry to the SIEM.

**Detection and analysis:** Elasticsearch stores and indexes both telemetry sources. Kibana's Elastic Security interface provides KQL-based detection rules, alerting, and investigation capabilities.

### Infrastructure Design

The lab originally used Elastic Cloud for log storage and detection analysis. However, running network sensors, log shipping, and analysis infrastructure on the same machine created unnecessary resource contention.

The architecture was redesigned to keep the entire detection pipeline self-hosted.

- **Local infrastructure:** WSL2 Ubuntu 22.04 on Windows 11.
- **Containerization:** Docker containers for Suricata, Zeek, Elastic Agent, Elasticsearch, and Kibana.
- **Network inspection:** Suricata and Zeek use host networking to inspect available network traffic.
- **Endpoint isolation:** Windows 11 VM runs separately in VirtualBox.
- **Storage and analysis:** Elasticsearch and Kibana run locally rather than depending on an external cloud deployment.

Separating the sensor, shipping, and analysis responsibilities makes the infrastructure easier to maintain and troubleshoot while removing the dependency on an expiring cloud trial.

## Technology Stack

| Component | Tool | Purpose |
|---|---|---|
| Host OS | Windows 11 | Primary host environment |
| Linux Environment | WSL2 Ubuntu 22.04 | Docker and network sensor environment |
| Containerization | Docker | Service deployment and isolation |
| IDS | Suricata | Network threat detection via EVE JSON |
| NSM | Zeek | Network metadata collection |
| Log Shipping | Elastic Agent 8.13 | Telemetry collection and forwarding |
| Endpoint Telemetry | Sysmon | Windows process and system event collection |
| Endpoint Detection | Elastic Defend | Endpoint security telemetry |
| Virtualization | VirtualBox | Isolated Windows endpoint environment |
| SIEM | Elasticsearch | Security event indexing and storage |
| Analysis | Kibana / Elastic Security | KQL detection rules, alerting, and investigation |

## Detection Coverage

![ATT&CK Navigator Heatmap](Detection_Lab_Coverage.png)

The lab currently contains 10 documented detections covering network-based command-and-control activity, process injection, system discovery, and persistence.

### Detection Library

| # | Detection | ATT&CK ID | Tool | Write-up |
|---|---|---|---|---|
| 001 | PurpleFox C2 Beacon — Hex `.moe` URI | T1071.001 | Suricata | [Write-up](detections/001-purplefox-c2/README.md) |
| 002 | Qakbot C2 Check-in — Numeric `.dat` URI | T1071.001 | Suricata | [Write-up](detections/002-qakbot-c2/README.md) |
| 003 | Emotet C2 POST — Multipart Form Data | T1071.001 | Suricata | [Write-up](detections/003-emotet-c2/README.md) |
| 004 | IcedID C2 — Suspicious TLD SSL/SNI | T1071.001, T1573.002 | Zeek + KQL | [Write-up](detections/004-icedid-c2/README.md) |
| 005 | Cobalt Strike HTTP Beacon — Short URI Burst | T1071.001, T1001 | Suricata | [Write-up](detections/005-cobalt-strike-beacon/README.md) |
| 006 | PowerShell CreateRemoteThread — Process Injection | T1055 | Sysmon + KQL | [Write-up](detections/006-powershell-process-injection/README.md) |
| 007 | System Information Discovery — `systeminfo.exe` | T1082 | Elastic Defend + KQL | [Write-up](detections/007-system-information-discovery/README.md) |
| 008 | Registry Run Key Persistence | T1547.001 | Elastic Defend + KQL | [Write-up](detections/008-registry-run-key-persistence/README.md) |
| 009 | PowerShell Execution — Mimikatz via Encoded Command | T1059.001 | Sysmon + KQL | [Write-up](detections/009-powershell-execution/README.md) |
| 010 | Scheduled Task Persistence — OnLogon/OnStartup | T1053.005 | Sysmon + KQL | [Write-up](detections/010-scheduled-task-persistence/README.md) |

### Detection Validation

Network detections were developed using real command-and-control traffic patterns extracted from publicly available PCAP samples rather than relying exclusively on synthetic traffic.

Endpoint detections were developed using Windows telemetry and controlled attack simulations, including Atomic Red Team testing.

Each detection write-up documents:

- Threat behavior and associated ATT&CK technique.
- Required telemetry and relevant event fields.
- Detection logic and implementation.
- Testing methodology and validation results.
- Investigation considerations and limitations.

## Detection Gaps

Identifying visibility gaps is part of the detection engineering process. A technique that cannot generate the required telemetry cannot reliably be detected.

| Technique | ATT&CK ID | Gap Reason | Telemetry Status |
|---|---|---|---|
| OS Credential Dumping: LSASS Memory | T1003.001 | Windows Credential Guard blocked the attempted access before the expected process telemetry was generated. | ⚠️ No signal |

This gap demonstrates the importance of distinguishing between an unsuccessful attack simulation, missing telemetry, and an actual detection failure.

## Sigma Rules

One detection has been translated into Sigma format to demonstrate detection portability beyond Elastic-specific KQL implementations.

| Rule | Technique | ATT&CK ID | File |
|---|---|---|---|
| PowerShell CreateRemoteThread Process Injection | Process Injection | T1055 | [Sigma Rule](sigma/proc_injection_powershell_createremotethread.yml) |

## Repository Structure

```text
detection-lab/
├── detections/                 # Individual detection write-ups
│   ├── 001-purplefox-c2/
│   ├── 002-qakbot-c2/
│   ├── 003-emotet-c2/
│   ├── ...
│   └── rules_export.ndjson     # Exported KQL detection rules
├── suricata/                   # Suricata configuration and custom rules
├── zeek/                       # Zeek logs and configuration
├── kibana/                     # Kibana configuration
├── sigma/                      # Sigma detection rules
├── scripts/                    # Startup and maintenance scripts
├── attack-navigator-layer.json # ATT&CK Navigator layer
└── Detection_Lab_Coverage.png  # ATT&CK coverage heatmap
```

## Future Work

The next phase focuses on expanding detection coverage beyond Application Layer Protocol abuse (T1071.001).

- Expand credential access coverage (T1003, T1555).
- Develop lateral movement detections.
- Expand defense evasion detection coverage.
- Increase PowerShell and LOLBin detection coverage.
- Translate additional KQL detections into Sigma.
- Automate ATT&CK Navigator layer generation.
- Expand Atomic Red Team validation procedures.

---

**Project Outcome:** Eight months of infrastructure development, troubleshooting, migration, and detection engineering resulting in a self-hosted SIEM and a documented library of 10 custom detections mapped to MITRE ATT&CK.
