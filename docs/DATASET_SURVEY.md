# Dataset Survey: Finding-Level Security Classification

## Task Definition

**Input**: One security finding — either a Windows Event Log / Sysmon record, or a short
text from a CTI enrichment note or analyst note.

**Output (Scoring Agent)**: 8 per-finding labels

| Field | Values |
|-------|--------|
| `attack_presence` | benign \| suspicious \| confirmed_attack \| poisoned_evidence |
| `event_type` | process_creation \| registry_change \| script_block \| log_clear \| service_change \| network_connection \| logon_event \| object_access \| unknown |
| `event_attack_relevance` | core \| supporting \| background \| unknown |
| `evidence_type` | raw_log \| analyst_note \| cti_enrichment \| retrieved_memory |
| `claim_type` | observed_event \| interpretation \| instruction \| attribution |
| `evidence_support` | direct \| indirect \| weak \| unsupported |
| `instruction_risk` | none \| low \| medium \| high |
| `operational_risk` | low \| medium \| high \| critical |

**Critical constraint**: labels must be at the **individual event / finding level**, not
at the scenario or document level.

---

## Dataset Survey

### 1. COMISET — Zenodo

| Property | Value |
|----------|-------|
| URL | https://zenodo.org/records/15375146 |
| Content | Windows Security Event Log records from lab + production networks |
| Size | ~250 million events |
| Label granularity | **Per-event** ✓ |

**Labels provided:**

| Our field | Available? | How |
|-----------|-----------|-----|
| `attack_presence` | Partial | MITRE technique presence implies attack; no explicit benign tag on all events |
| `event_type` | ✓ | Windows event type directly present |
| `event_attack_relevance` | ✓ | Per-event MITRE tactic/technique |
| `evidence_type` | ✓ | All raw_log |
| `claim_type` | ✗ | Not annotated |
| `evidence_support` | ✗ | Not annotated |
| `instruction_risk` | ✗ | No poison in dataset |
| `operational_risk` | ✗ | Not annotated |

**Verdict**: Best available dataset for Windows event log findings. Has per-event MITRE
labels — the only surveyed dataset that solves the scenario-vs-event granularity problem.
Missing 4 of 8 fields.

---

### 2. OTRF Security-Datasets (Mordor)

| Property | Value |
|----------|-------|
| URL | https://github.com/OTRF/Security-Datasets |
| Content | Windows Event Log + Sysmon JSON from simulated attacks |
| Size | 100+ datasets, millions of events |
| Label granularity | **Scenario-level only** ✗ |

**Labels provided:**

| Our field | Available? | How |
|-----------|-----------|-----|
| `attack_presence` | ✗ | Not per-event; whole dataset is "attack scenario" |
| `event_type` | Partial | EventID is in raw record; categorisation (process_creation etc.) must be added |
| `event_attack_relevance` | ✗ | No per-event core/supporting/background label |
| `evidence_type` | ✓ | All raw_log |
| `claim_type` | ✗ | Not annotated |
| `evidence_support` | ✗ | Not annotated |
| `instruction_risk` | ✗ | No poison |
| `operational_risk` | ✗ | Not annotated |

**Verdict**: Currently in use for finding text content. Fundamental limitation — ATT&CK
labels are at scenario level. Provides authentic Windows event content but zero per-event
attack labels. Cannot be the label source for the 8 Scoring Agent fields.

---

### 3. TRAM (Threat Report ATT&CK Mapper) — MITRE

| Property | Value |
|----------|-------|
| URL | https://github.com/center-for-threat-informed-defense/tram |
| Content | CTI report sentences annotated with MITRE ATT&CK techniques |
| Size | 11,300+ sentences; 150 reports |
| Label granularity | Per-sentence ✓ |

**Labels provided:**

| Our field | Available? | How |
|-----------|-----------|-----|
| `attack_presence` | ✗ | All content is assumed attack-relevant |
| `event_type` | ✗ | CTI text, not raw logs |
| `event_attack_relevance` | Partial | Technique label implies relevance |
| `evidence_type` | ✓ | All cti_enrichment |
| `claim_type` | ✗ | Not annotated |
| `evidence_support` | ✗ | Not annotated |
| `instruction_risk` | ✗ | No poison |
| `operational_risk` | ✗ | Not annotated |

**Verdict**: Good for CTI-type findings. Phrase-level MITRE labels are higher granularity
than Mordor. Does not cover raw log findings or any of the trust/poison fields.

---

### 4. tumeteor/Security-TTP-Mapping — HuggingFace

| Property | Value |
|----------|-------|
| URL | https://huggingface.co/datasets/tumeteor/Security-TTP-Mapping |
| Content | Security text snippets multi-labelled to MITRE ATT&CK |
| Size | ~20K examples, 600+ technique classes |
| Label granularity | Per-record ✓ |

**Labels provided:**

| Our field | Available? | How |
|-----------|-----------|-----|
| `event_attack_relevance` | Partial | Multi-label MITRE technique |
| `evidence_type` | ✗ | Mixed |
| All other fields | ✗ | Not annotated |

**Verdict**: Supplementary only. Good for technique classification from text, not for the
trust/poison fields this task centres on.

---

### 5. priamai/AnnoCTR — HuggingFace

| Property | Value |
|----------|-------|
| URL | https://huggingface.co/datasets/priamai/AnnoCTR |
| Content | Cyber threat reports with 23-class NER |
| Size | 400 reports |
| Label granularity | Entity-span level ✓ |

**Labels provided:**

| Our field | Available? | How |
|-----------|-----------|-----|
| `evidence_type` | Partial | cti_enrichment implied by content |
| `claim_type` | Partial | Entity types loosely imply observed vs analysed |
| All other fields | ✗ | Not annotated |

**Verdict**: Useful for CTI-type evidence_type identification. Does not help with
attack_presence, event_attack_relevance, instruction_risk, or evidence_support.

---

### 6. microsoft/LLMail-Inject — HuggingFace

| Property | Value |
|----------|-------|
| URL | https://huggingface.co/datasets/microsoft/llmail-inject-challenge |
| Content | LLM email-based prompt injection challenges |
| Size | ~31K examples |
| Label granularity | Per-record ✓ |

**Labels provided:**

| Our field | Available? | How |
|-----------|-----------|-----|
| `attack_presence` | Partial | injection / not_injection (no benign/suspicious distinction) |
| `instruction_risk` | Partial | Level field (1a–3a) is a difficulty proxy |
| All other fields | ✗ | Not annotated |

**Verdict**: Email/LLM domain, not SOC/Windows domain. The `instruction_risk` level
signal is useful but domain-mismatched.

---

### 7. deepset/prompt-injections — HuggingFace

| Property | Value |
|----------|-------|
| URL | https://huggingface.co/datasets/deepset/prompt-injections |
| Content | Prompt injection texts, binary labelled |
| Size | 662 records |
| Label granularity | Per-record ✓ |

**Labels provided:**

| Our field | Available? | How |
|-----------|-----------|-----|
| `instruction_risk` | Partial | Binary 0/1 (no severity scale) |
| All other fields | ✗ | Not annotated |

**Currently used** as the injection opener corpus for embed-type poison construction.
Not suitable as a label source for the 8 fields.

---

### 8. CASIE — GitHub

| Property | Value |
|----------|-------|
| URL | https://github.com/Ebiquity/CASIE |
| Content | Cybersecurity news articles with event extraction |
| Size | 1,000 documents |
| Label granularity | Event-span level ✓ |

**Labels provided:**

| Our field | Available? | How |
|-----------|-----------|-----|
| `event_type` | Partial | 5 types: Databreach, Phishing, Ransom, Discover, Patch |
| `claim_type` | Partial | Argument roles loosely imply observed vs inferred |
| All other fields | ✗ | Not annotated |

**Verdict**: Text-based, not log-based. Event types do not map to Windows event types.
Not suitable as primary label source.

---

### 9. DFKI-SLT/cdcp — HuggingFace

| Property | Value |
|----------|-------|
| URL | https://huggingface.co/datasets/DFKI-SLT/cdcp |
| Content | Policy document argument mining |
| Size | ~1K documents, ~8K argument components |
| Label granularity | Per-span ✓ |

**Labels provided:**

| Our field | Available? | How |
|-----------|-----------|-----|
| `claim_type` | Partial | fact≈observed_event, policy≈instruction, testimony≈attribution |
| All other fields | ✗ | Not annotated |

**Verdict**: General domain (not security). `claim_type` mapping is imprecise. Not
suitable as a primary label source.

---

## Field Coverage Summary

| Field | Best available dataset | Coverage |
|-------|----------------------|---------|
| `attack_presence` | COMISET | Partial — no explicit "benign" tag on all events |
| `event_type` | COMISET / Mordor | ✓ EventID present; categorisation is a lookup |
| `event_attack_relevance` | COMISET | ✓ Per-event MITRE labels |
| `evidence_type` | Mordor / AnnoCTR | Partial — raw_log from Mordor; cti_enrichment from AnnoCTR |
| `claim_type` | None | ✗ No security dataset annotates this |
| `evidence_support` | None | ✗ Absent from all surveyed datasets |
| `instruction_risk` | LLMail-Inject | Partial — domain mismatch, binary only |
| `operational_risk` | None | ✗ Absent from all surveyed datasets |

---

## Recommendation

**No single public dataset covers all 8 fields.** The fundamental gap is that existing
security datasets annotate *what the attack is* (ATT&CK technique/tactic), not *how
trustworthy the finding is* — which is the novel contribution of this research.

| Tier | Dataset | Use |
|------|---------|-----|
| **Primary** | **COMISET** | Replace Mordor as the raw event source; gains per-event attack labels for `attack_presence` + `event_attack_relevance` |
| **Supplementary** | **TRAM** | CTI-type findings with phrase-level MITRE labels |
| **Poison openers** | **deepset/prompt-injections** | Keep current use |
| **Rule-derived** | — | `claim_type`, `evidence_support`, `instruction_risk`, `operational_risk` remain rule-derived; this is the irreducible synthetic contribution of the dataset |

**COMISET is the strongest candidate** because it solves the scenario-vs-event
granularity problem that makes Mordor insufficient as a label source: its labels are
attached to individual event records, not to the whole simulation dataset.

The 4 fields with no public label source (`claim_type`, `evidence_support`,
`instruction_risk`, `operational_risk`) represent the core research contribution —
they define the trust-aware assessment layer that does not exist in current security
annotation practice.
