# SentinelAI â€” Model Evaluation Report

## 1\. Overview

This document summarizes the evaluation of SentinelAI's intrusion detection Random Forest model using CICIDS2017 and UNSW-NB15 datasets.

Four experiments were conducted to examine model performance under different evaluation conditions:

1. CICIDS2017 random train/test split using all 69 features.
2. CICIDS2017 per-file row-order split using all 69 features.
3. CICIDS2017 training and testing using 8 shared features.
4. Cross-dataset evaluation: train on CICIDS2017 and test on UNSW-NB15 using 8 shared features.

The purpose is to evaluate not only accuracy but also generalization, false-positive rates, and the effects of dataset distribution differences.

## 2\. Evaluation Results

|Experiment|Features|Accuracy|Macro Precision|Macro Recall|Macro F1|FPR|
|-|-:|-:|-:|-:|-:|-:|
|CICIDS2017 Random Split|69|0.9949|0.8466|0.9896|0.8730|0.5815%|
|CICIDS2017 Ordered Split|69|0.9823|0.6886|0.7031|0.6632|1.3264%|
|CICIDS2017 â†’ CICIDS2017|8|0.9956|0.9909|0.9921|0.9915|0.2863%|
|CICIDS2017 â†’ UNSW-NB15|8|0.4494|0.2247|0.5000|0.3101|0.0000%|

**Metric definitions:**

* Accuracy: Proportion of correctly classified records.
* Macro Precision: Average precision across classes, giving each class equal weight.
* Macro Recall: Average recall across classes, giving each class equal weight.
* Macro F1: Average F1-score across classes.
* False Positive Rate (FPR): Proportion of benign records incorrectly classified as attacks.

For multiclass experiments, FPR treats BENIGN as the negative class and all other classes as attacks. The cross-dataset experiment uses binary BENIGN-versus-ATTACK classification.

## 3\. Random Split Evaluation

The Random Forest model was evaluated using a stratified 80/20 random train/test split on CICIDS2017 with all 69 features.

Results:

* Accuracy: 99.49%
* Macro Precision: 84.66%
* Macro Recall: 98.96%
* Macro F1: 87.30%
* FPR: 0.5815%

The model achieved high accuracy and recall. However, the relatively lower macro precision and macro F1 indicate that performance was not equally strong across all attack categories. In particular, Bot detection had poor precision despite high recall.

## 4\. Ordered Split Evaluation

A per-file row-order split was performed, using the first 70% of each source dataset file for training and the remaining 30% for testing.

Results:

* Accuracy: 98.23%
* Macro Precision: 68.86%
* Macro Recall: 70.31%
* Macro F1: 66.32%
* FPR: 1.3264%

Performance declined compared with the random split. Bot detection remained particularly weak, while DoS detection also experienced a noticeable reduction in recall.

The test partition contained zero WebAttack records, so WebAttack performance could not be evaluated. Its zero-support class is included in the reported macro averages and affects their interpretation.

**Important limitation:** The source files were divided by row order, but chronological ordering was not independently verified using timestamps. Therefore, this experiment is a per-file ordered holdout rather than a confirmed chronological evaluation.

## 5\. Eight-Feature CICIDS2017 Evaluation

To support cross-dataset evaluation, the CICIDS2017 model was trained and tested using eight shared features:

1. Flow Duration
2. Total Fwd Packets
3. Total Backward Packets
4. Fwd Packets Length Total
5. Bwd Packets Length Total
6. Flow Bytes/s
7. Flow Packets/s
8. Avg Packet Size

The problem was converted into binary classification:

* 0 = BENIGN
* 1 = ATTACK

Results:

* Accuracy: 99.56%
* Macro Precision: 99.09%
* Macro Recall: 99.21%
* Macro F1: 99.15%
* FPR: 0.2863%

The model performed strongly when evaluated on the same dataset using the reduced feature set. However, this result does not establish that the model will generalize to other network environments.

## 6\. Cross-Dataset Evaluation: CICIDS2017 â†’ UNSW-NB15

The Random Forest model trained on CICIDS2017 using the eight shared features was evaluated on the UNSW-NB15 testing dataset.

The UNSW-NB15 dataset contained 82,332 records:

* 37,000 benign records.
* 45,332 attack records.

Results at the default classification threshold of 0.5:

* Accuracy: 44.94%
* Macro Precision: 22.47%
* Macro Recall: 50.00%
* Macro F1: 31.01%
* FPR: 0.00%
* ROC-AUC: 0.4007
* Average Precision: 0.5148

The confusion matrix was:

|Actual / Predicted|BENIGN|ATTACK|
|-|-:|-:|
|BENIGN|37,000|0|
|ATTACK|45,332|0|

The model classified every UNSW-NB15 record as benign and failed to detect any attacks.

Although the false-positive rate was zero, this was not evidence of a successful intrusion detection system. The model achieved this result by failing to identify attacks altogether.

### 6.1 Threshold Analysis

Several classification thresholds were examined to determine whether lowering the default threshold could improve detection.

|Threshold|Predicted Attacks|Precision|Recall|F1|FPR|
|-:|-:|-:|-:|-:|-:|
|0.50|0|0.0000|0.0000|0.0000|0.0000|
|0.40|2|0.5000|0.0000|0.0000|0.0000|
|0.30|25|0.9600|0.0005|0.0011|0.0000|
|0.20|990|0.0929|0.0020|0.0040|0.0243|
|0.10|1,729|0.2389|0.0091|0.0176|0.0356|
|0.05|3,032|0.3420|0.0229|0.0429|0.0539|
|0.01|9,540|0.3398|0.0715|0.1182|0.1702|

Lowering the threshold increased the number of detected attacks but also increased false positives. Even at a threshold of 0.01, attack recall reached only 7.15%, with a false-positive rate of 17.02%.

Therefore, threshold adjustment alone does not solve the cross-dataset generalization problem.

## 7\. Distribution Shift and Deployment Implications

The cross-dataset experiment demonstrates substantial distribution shift between CICIDS2017 and UNSW-NB15. Although both datasets were transformed into the same eight feature names, their statistical distributions differed significantly. For example, the median Flow Bytes/s was approximately 2,738.9 in CICIDS2017 training data and 305,372.3 in UNSW-NB15. The model's ROC-AUC of 0.4007 indicates that its attack probability ranking did not transfer reliably to the external dataset. The results show that high accuracy on one dataset does not guarantee reliable detection in a different network environment. Consequently, SentinelAI should not rely on a model trained on one dataset without additional cross-environment validation and suitable training data.

## 8\. Conclusion

The experiments show that evaluation methodology and dataset selection significantly affect intrusion detection performance.

The random-split and same-dataset reduced-feature experiments produced strong results, while the per-file ordered holdout showed weaker performance. Most importantly, cross-dataset testing revealed that the CICIDS2017-trained model failed to generalize to UNSW-NB15.

These findings establish the importance of realistic evaluation, distribution-shift analysis, and external dataset validation when developing a dependable intrusion detection system.

**Evaluation status:** Phase 1C model evaluation experiments documented.

## Phase 2 â€” RAG Retrieval and AI Threat Analysis Evaluation

### 9. RAG Retrieval Evaluation

**Evaluation setup**

- Knowledge collection: `security_knowledge`
- Embedding model: `nomic-embed-text`
- Vector database: Qdrant
- Number of evaluation questions: 30
- Retrieval depth: Top 5 results
- Evaluation method: Expected MITRE technique IDs or document/playbook titles checked against retrieved metadata.

**Results**

| Metric | Correct retrievals | Score |
|---|---:|---:|
| hit@1 | 20/30 | 66.7% |
| hit@3 | 26/30 | 86.7% |
| hit@5 | 26/30 | 86.7% |

**Result: Passed.** The hit@5 score of 86.7% exceeds the project target of 80%.

**Missed questions**

1. Network port scanning and open services â€” expected T1046; related Active Scanning techniques were retrieved instead.
2. Failed logins followed by a successful login â€” relevant authentication material was retrieved, but the expected brute-force playbook was not in the top five.
3. Network controls for DDoS mitigation â€” relevant MITRE techniques were retrieved, but the expected OWASP document was not in the top five.
4. Reducing exposed network services â€” related techniques were retrieved, but T1046 was not in the top five.

**Limitations**

This evaluation checks predefined expected identifiers and titles in the retrieved metadata. It measures retrieval coverage rather than the factual correctness of generated answers. The four missed questions provide opportunities for future retrieval improvements.

### 10. Manual AI Threat Analysis Evaluation

Twenty detections were manually reviewed to assess the quality of the generated AI threat analyses.

Each analysis was assessed using four criteria:

- Summary accuracy: 0â€“5 points.
- Attack technique accuracy: 0â€“5 points.
- Evidence relevance: 0â€“5 points.
- Recommended action quality: 0â€“5 points.

The maximum score per detection was 20 points.

| ID | Detection | Summary | Technique | Evidence | Actions | Total |
|---:|---|---:|---:|---:|---:|---:|
| 1 | WebAttack | 4 | 4 | 4 | 4 | 16 |
| 2 | BruteForce | 4 | 5 | 5 | 4 | 18 |
| 3 | BruteForce | 4 | 5 | 5 | 5 | 19 |
| 4 | Bot | 4 | 4 | 4 | 5 | 17 |
| 5 | BruteForce | 4 | 5 | 5 | 5 | 19 |
| 6 | DDoS | 5 | 5 | 5 | 4 | 19 |
| 7 | DoS | 4 | 4 | 3 | 4 | 15 |
| 8 | PortScan | 5 | 5 | 5 | 5 | 20 |
| 9 | WebAttack | 4 | 4 | 4 | 4 | 16 |
| 10 | BruteForce | 4 | 5 | 5 | 4 | 18 |
| 11 | BruteForce | 4 | 5 | 5 | 4 | 18 |
| 12 | WebAttack | 4 | 4 | 4 | 4 | 16 |
| 13 | WebAttack | 4 | 4 | 4 | 4 | 16 |
| 14 | DoS | 4 | 4 | 3 | 4 | 15 |
| 15 | DoS | 4 | 4 | 3 | 4 | 15 |
| 16 | DDoS | 4 | 5 | 4 | 4 | 17 |
| 17 | DDoS | 5 | 5 | 4 | 4 | 18 |
| 18 | PortScan | 5 | 5 | 5 | 4 | 19 |
| 19 | PortScan | 4 | 5 | 4 | 4 | 17 |
| 20 | Bot | 4 | 3 | 4 | 5 | 16 |
| **Total** | **20 detections** | **84** | **89** | **85** | **84** | **344/400** |

**Overall manual score: 86%.**

#### 10.1 Key observations

- BruteForce analyses generally retrieved relevant authentication and password-guessing knowledge, including MITRE T1110 and its sub-techniques.
- DDoS analyses generally identified T1498 and provided relevant network traffic filtering and mitigation recommendations.
- PortScan analyses successfully retrieved the port-scan playbook and relevant MITRE techniques T1046 and T1595.
- WebAttack analyses commonly identified T1190, although the available event information did not independently prove successful exploitation or SQL injection.
- Some DoS analyses included T1046, which is related to network service discovery rather than denial of service.
- Bot analysis retrieved the botnet command-and-control playbook. However, the relationship between T1071 and the retrieved MITRE evidence should be improved.
- Similar detections sometimes produced repetitive recommendations.

#### 10.2 Confidence interpretation

The Random Forest confidence value represents the model's prediction probability for the selected class. The LLM confidence represents its assessment of the available supporting evidence.

These values measure different things and should not be interpreted interchangeably. A high Random Forest probability does not independently confirm an attack.

The backend's `grounded` flag indicates that at least one cited source ID matches a retrieved source. It does not independently establish that every generated claim is fully supported.

#### 10.3 Evaluation limitations

- The manual assessment is subjective and should not be treated as a formal independent security analyst benchmark.
- Retrieved knowledge provides context but does not independently prove that an attack occurred.
- Synthetic or dataset-replayed detections are not equivalent to live production network telemetry.
- Threat intelligence providers were not configured with API keys during this evaluation, so external IP reputation enrichment was limited.
- Human verification remains necessary before containment or other consequential security actions.

### 11. Phase 2 Conclusion

The Phase 2 implementation demonstrates a functioning retrieval-augmented threat analysis workflow using Qdrant, Ollama embeddings, MITRE ATT&CK, CISA KEV, OWASP documentation, and security playbooks.

The retrieval evaluation achieved 86.7% hit@5, exceeding the 80% target. The twenty manually reviewed AI analyses received an aggregate score of 344/400 (86%).

The evaluation also identified areas for improvement, including more precise technique mapping, better event-specific evidence, reduced repetition in recommendations, and stronger validation of generated claims.

The results demonstrate a working knowledge-grounded analysis capability, but do not establish that the system is ready for autonomous incident response or production deployment.


## Phase 3 â€” Multi-Agent Investigation Evaluation

### 12. Scenario-Based Investigation Evaluation

Six investigations were completed across five scenario types generated by the Phase 3 scenario-testing script. All investigations completed successfully, produced LLM-generated reports, and remained pending human review.

| Scenario | Expected risk level | Actual risk | Expected key signal found? | Citations relevant? | Actions sensible? | Approval flagged? | Time (s) |
|---|---|---|---|---|---|---|---:|
| BruteForce followed by successful login (#9) | Critical | Critical (83) | Yes â€” failed logins and subsequent success | Mostly relevant; claims require verification | Yes | Yes | 243 |
| PortScan with related BruteForce activity (#10) | High | High (61) | Yes â€” scan activity and related authentication failures | Relevant MITRE and port-scan knowledge | Yes | Yes | 260 |
| BruteForce related to PortScan (#11) | High | High (71) | Partial â€” correlation found failures, but report wording was imprecise | Relevant brute-force knowledge | Yes | Yes | 216 |
| SQL Injection (#12) | High | High (64) | Yes â€” suspicious SQL injection request paths | Relevant OWASP and SQL injection knowledge | Yes | Yes | 253 |
| DDoS, 30 detections (#13) | High | High (72) | Yes â€” 30 detections, high confidence, short duration | Relevant MITRE denial-of-service techniques | Yes | Yes | 216 |
| BruteForce followed by successful login (#14) | Critical | Critical (83) | Yes â€” correlation found five failures followed by success | Relevant brute-force knowledge | Yes | Yes | 217 |

**Evaluation notes:**

- Expected risk levels are evaluator judgments based on the scenario design, not ground-truth labels supplied by a formal benchmark.
- Investigation #11's report described three failed logins, although its evidence included a mixture of authentication and network-flow detections. This is a reporting accuracy limitation.
- Investigations #9 and #14 correctly raised risk due to successful authentication following repeated failures.
- Investigation #10 identified multi-stage activity involving PortScan and BruteForce.
- Investigation #12 identified the supplied SQL injection request paths and retrieved relevant prevention guidance.
- Investigation #13 retrieved relevant denial-of-service techniques and recommendations.
- All six reports contained at least one citation matching retrieved knowledge. Citation presence does not prove that every report statement was supported.
- All recommended actions in the six reviewed investigations required approval. No actual remediation was executed.

### 13. Investigation Pipeline Metrics

| Metric | Result |
|---|---:|
| Investigations evaluated | 6 |
| Completed successfully | 6 |
| Completion rate | 100% |
| Pipeline failures | 0 |
| LLM reports generated | 6 |
| Template fallback reports | 0 |
| Fallback rate | 0% |
| Reports with at least one matched citation | 6/6 |
| Grounded rate (minimum citation-matching criterion) | 100% |
| Average risk score | 72.33/100 |
| Average investigation duration | Approximately 234 seconds (3 min 54 sec) |
| Human reviews pending | 6/6 |

**Important interpretation:** The 100% grounded rate refers only to the system's minimum criterion of having at least one citation ID matching a retrieved source. It does not mean all claims in all reports were fully grounded or independently verified.

### 14. Risk Score Results

| Investigation | Category | Risk score | Risk level |
|---|---|---:|---|
| #9 | BruteForce | 83 | Critical |
| #10 | PortScan | 61 | High |
| #11 | BruteForce | 71 | High |
| #12 | SQLInjection | 64 | High |
| #13 | DDoS | 72 | High |
| #14 | BruteForce | 83 | Critical |
| **Average** | | **72.33** | |

The risk engine produced deterministic scores based on detection severity, detector confidence, event volume, correlation, and possible-compromise indicators. In particular, the successful login after repeated failures contributed 20 additional points in Investigations #9 and #14.

### 15. Phase 3 Evaluation Limitations

- The scenario evaluation currently contains six investigations, below the tutorial's suggested 20+ investigation evaluation.
- Repeated investigations of the same scenarios would evaluate consistency but would not represent 20 independent attack scenarios.
- The source IPs used by the scenario script are reserved documentation addresses and are not real threat actors.
- The investigation pipeline uses dataset-replayed network-flow features and simulated authentication/web events, not live production telemetry.
- LLM-generated reports may contain inaccuracies or inconsistencies, even when citations are present.
- Citation matching is a basic validation check and does not establish complete factual grounding.
- Threat-intelligence enrichment does not provide real-world reputation for the reserved scenario IP addresses.
- Recommended actions are not automatically executed. Human approval remains required.
- Investigation duration is affected by local LLM inference performance and hardware.

### 16. Phase 3 Conclusion

The Phase 3 implementation successfully demonstrated incident grouping, tenant-scoped incident management, multi-agent investigation, deterministic risk scoring, knowledge retrieval, report generation, agent activity tracking, and human review controls.

All six scenario investigations completed successfully with LLM-generated reports, matched retrieval citations, and approval requirements for recommended actions. The risk engine identified elevated risk in the simulated scenarios, including critical risk when successful authentication followed repeated login failures.

The evaluation also identified report accuracy and evidence consistency as areas requiring further improvement. Six investigations provide useful initial evidence of pipeline functionality but are insufficient to claim a comprehensive 20+ investigation evaluation or production readiness.

**Evaluation status:** Initial Phase 3 scenario evaluation completed; extended 20+ investigation evaluation remains outstanding.

---

# Phase 4 â€” n8n Automation Security and Evaluation

## 17. Security Design

SentinelAI integrates n8n for automated incident notifications, investigation workflows, scheduled summaries, and knowledge-base maintenance. The following security controls were implemented to reduce the risks associated with this integration.

| Security risk | Implemented protection |
|---|---|
| Unauthorized requests to backend webhooks | Shared-secret authentication using the `X-Sentinel-Secret` header |
| Compromise of n8n automation credentials | Separate automation keys from ingestion API keys; keys are stored as hashes and restricted to automation endpoints |
| Unauthorized network access to n8n | n8n is configured to bind to localhost only |
| Prompt injection through attacker-controlled event data | Alert payloads contain short, controlled fields instead of raw event data |
| Excessive alert generation | High/critical incident filtering and duplicate-alert prevention |
| n8n or Telegram service outage | Notification delivery failures are handled without interrupting event ingestion |
| Loss of n8n encryption key | Encryption key backup is maintained securely |
| Exposure of sensitive security information | Notifications contain incident identifiers and short summaries rather than complete event payloads |

### 17.1 Known Security Limitations

1. **Single operator notification channel:** All organizations currently share one operator notification channel. A multi-organization deployment should provide separate notification channels and settings for each organization. Per-organization notification settings are planned for Phase 6.

2. **Shared knowledge-base refresh permission:** An automation key belonging to any organization can trigger the shared knowledge-base refresh. The operation is rate-limited to two requests per hour and is idempotent, but a dedicated platform-administrator role would provide stronger access control.

3. **No Telegram approval buttons:** Telegram approval buttons are not implemented because this design would require exposing n8n to the internet. Human approval remains available through the SentinelAI application.

These limitations should be considered before deploying SentinelAI in a multi-tenant production environment.

## 18. Phase 4 Automation Evaluation

The following measures are used to evaluate the reliability and effectiveness of the n8n automation integration.

| Measure | Evaluation method |
| Webhook acknowledgement latency | Measure the elapsed time between sending an event to the n8n webhook and receiving its HTTP response. Perform five runs and calculate average, minimum, and maximum response times. |
| Alert latency | Measure the time between sending attack events and receiving the Telegram notification. Perform five runs and compare n8n execution timestamps. |
| Alert precision | Count how many alerts generated during a scenario run correspond to genuinely warranted incidents. |
| Duplicate alerts | Count duplicate alerts for the same incident. Expected result: zero. |
| Resilience | Stop the n8n container, submit attack events, verify that detection and incident creation continue, then restart n8n and verify new notification delivery. |
| Automatic investigation coverage | Calculate the percentage of high/critical incidents investigated without manual initiation. |
| Retry safety | Trigger automatic investigation twice for the same incident and verify that only one investigation is started. |

### 18.1 Evaluation Results

The following table is reserved for measurements collected during practical evaluation. Values should be entered only after the corresponding test has been performed.

| Measure | Result | Status |
|---|---|---|
| Webhook acknowledgement latency | Average: 2,203.19 ms (5 runs; min: 2,155.43 ms; max: 2,248.96 ms) | Measured |
| Alert precision | Pending scenario evaluation | Not yet measured |
| Duplicate alerts | Automated test verifies one alert per incident | Automated test passed |
| Resilience during n8n outage | Automated test verifies ingestion continues when notification delivery fails | Automated test passed |
| Automatic investigation coverage | Pending scenario evaluation | Not yet measured |
| Retry safety | Duplicate investigation request returns an existing investigation without starting another | Automated test passed |
**Latency measurement method:** Five consecutive requests were sent to the published n8n Event Router using `backend/scripts/test_n8n.py`. The script measured elapsed time around each HTTP POST request using Python's `time.perf_counter()`. All five requests returned HTTP 200. The average webhook acknowledgement time was 2,203.19 ms, with a minimum of 2,155.43 ms and a maximum of 2,248.96 ms. These measurements represent webhook response time, not end-to-end email delivery time.

### 18.2 Automated Test Results

The complete SentinelAI test suite was executed using `pytest -v`.

| Test category | Result |
|---|---:|
| Complete project test suite | 46/46 passed (original Phase 4 run); latest expanded suite: 65/65 passed |
| Notification tests | 6/6 passed |
| Automation tests | 6/6 passed |
| Total failures | 0 |

The automated tests verified:

- Signed incident notifications sent to n8n.
- One alert per incident.
- Organization-scoped notification records.
- Ingestion continues when n8n is unavailable.
- No notification is sent when n8n is not configured.
- Investigation-completed notifications.
- Authentication requirements for automation endpoints.
- Separation between ingestion API keys and automation keys.
- Organization-isolated automation summaries.
- Idempotent automatic investigations.
- Protection against accessing another organization's incidents.
- Knowledge-base refresh endpoint behavior.

**Important:** Automated test results establish the behavior covered by the tests. They do not replace the five-run latency measurement or manual end-to-end evaluation.

### 18.3 Manual End-to-End Integration Test

A manual end-to-end test of the published n8n production workflow was performed on December 4, 2026.

**Test procedure**

1. Executed `backend/scripts/test_n8n.py` to send a test incident alert to the production webhook.
2. Verified that the webhook returned HTTP 200 with the message that the workflow was started.
3. Checked the n8n execution to confirm successful execution of the Webhook, Format message, Switch, If, Gmail, and HTTP Request nodes.
4. Verified that the critical incident alert email was received.
5. Inspected the HTTP Request response from the SentinelAI backend.

**Results**

| Test | Result |
|---|---|
| Production webhook acceptance | Passed (HTTP 200) |
| Incident alert routing | Passed |
| Critical incident email delivery | Passed |
| Backend HTTP Request | Passed |
| Backend response | Investigation ID 19 returned |
| Duplicate investigation protection | Passed; recent investigation reused |

The backend returned the following response:

```json
{
  "investigation_id": 19,
  "status": "running",
  "message": "A recent investigation already exists; duplicate avoided."
}
```
**Additional test: Low-severity alert filtering**

A second manual test was performed using a synthetic low-severity incident (incident ID 26).

**Test procedure**

1. Executed `python backend/scripts/test_n8n.py low`.
2. Verified that the production webhook returned HTTP 200.
3. Inspected the If node execution data.
4. Confirmed that the True Branch contained no output data.
5. Confirmed that the False Branch contained the low-severity event.
6. Verified that Gmail and HTTP Request nodes were not executed.
7. Confirmed that no email notification was received.

**Results**
| Test | Result |
|---|---|
| Low-severity webhook acceptance | Passed (HTTP 200) |
| Severity condition evaluation | Passed |
| True Branch | 0 items |
| False Branch | 1 item |
| Gmail notification suppression | Passed |
| Automatic investigation suppression | Passed |

**Conclusion:** The workflow correctly filters low-severity incidents. Only critical-severity incidents proceed through the True Branch to the notification and automatic investigation nodes.

## 19. Phase 4 Evaluation Limitations

- All organizations currently use one operator notification channel.
- Per-organization notification configuration is deferred to Phase 6.
- Knowledge-base refresh authorization should eventually use a dedicated platform-administrator role.
- Telegram approval buttons are not implemented.
- Webhook acknowledgement latency has been measured over five runs. End-to-end email delivery latency and broader alert precision require additional practical evaluation.
- Automated tests do not independently establish the reliability of a live Telegram delivery service.
- The system has been evaluated in a local development environment rather than a production deployment.

## 20. Phase 4 Conclusion

Phase 4 implemented n8n-based automation for incident notifications, investigation completion, review reminders, scheduled summaries, and knowledge-base maintenance.

The integration includes separate automation credentials, shared-secret webhook authentication, organization-scoped notification records, duplicate-alert prevention, and failure handling that prevents n8n outages from interrupting event ingestion.

The complete project test suite passed all 46 tests, including the notification and automation tests.

Webhook acknowledgement latency has been measured over five runs. End-to-end email delivery latency, alert precision, and automatic investigation coverage remain outstanding and require further practical evaluation before quantitative claims can be made.

**Evaluation status:** Phase 4 implementation and automated testing completed. Webhook acknowledgement latency measured; further end-to-end delivery and evaluation measurements remain outstanding.

---

# Phase 6E â€” Security Hardening Evaluation

## 21. HTTPS and Reverse Proxy Preparation

A Caddy reverse-proxy configuration was prepared in `infra/Caddyfile` as a template for future deployment.

The current development environment runs entirely on a local Windows machine and does not have a public domain configured.

| Item | Result |
|---|---|
| Caddy configuration file | Created |
| Public domain | Not configured |
| HTTPS certificate | Not configured |
| Caddy deployment | Deferred |
| Local development | Unchanged |

**Deployment limitations:**

- The current FastAPI routes use direct paths rather than an `/api` prefix. The reverse-proxy configuration must be adjusted before deployment.
- The frontend production directory may require an absolute path depending on the deployment environment.
- A real domain and appropriate DNS configuration are required before configuring public HTTPS.

Caddy has not been started, and public HTTPS has not been claimed as operational.

## 22. Secrets Management Review

The environment configuration was reviewed to identify weak credentials and prevent accidental exposure of secrets.

### 22.1 Environment File Protection

| Security check | Result |
|---|---|
| Root `.env` exists | Passed |
| Root `.env` excluded by `.gitignore` | Passed |
| `.env` tracked by Git | No |
| `.env` present in Git history | No evidence found |
| Separate `infra/.env` required | No |
| Hardcoded PostgreSQL Compose password | Removed |

### 22.2 PostgreSQL Credential Rotation

The original PostgreSQL owner password contained a weak placeholder value.

A new randomly generated password was created and applied to the existing PostgreSQL `sentinel` owner role.

The configuration was updated as follows:

- `DATABASE_URL` was updated with the new owner password.
- `POSTGRES_PASSWORD` was added to the root `.env`.
- Docker Compose now reads `${POSTGRES_PASSWORD}` instead of containing a hardcoded password.
- `APP_DATABASE_URL` and the existing `sentinel_app` runtime role were preserved.

**Connection verification:**

| Connection | Database role | Result |
|---|---|---|
| `DATABASE_URL` | sentinel | Connected |
| `APP_DATABASE_URL` | sentinel_app | Connected |

Both connections successfully accessed the `sentinelai` database after rotation.

The existing PostgreSQL containers were not recreated or restarted.

### 22.3 Backup Verification

The existing `sentinelai_phase6a_backup.dump` archive was inspected using PostgreSQL 16.15's `pg_restore --list`.

| Property | Result |
|---|---|
| Backup format | CUSTOM |
| Compression | gzip |
| Database | sentinelai |
| Archive entries | 195 |
| Archive listing | Successful |
| Test restoration | Not performed |

The archive was readable and contained important Phase 6A security objects, including the `app_private.valid_org_context()` function.

A complete test restoration remains outstanding.

## 23. Dependency Security Audit

### 23.1 Python Dependencies

The Python dependency audit was performed using `pip-audit`.

Command:

`pip-audit -r requirements.txt`

Result:

**No known vulnerabilities found.**

### 23.2 Frontend Dependencies

The initial `npm audit` identified five vulnerabilities:

- Three moderate vulnerabilities.
- Two critical vulnerabilities.

The affected dependency trees included `cross-spawn`, `minimatch`, and `vite`.

The issues were addressed using:

`npm audit fix`

No forced dependency upgrade was required.

The audit was repeated after the update.

**Final result:**

`found 0 vulnerabilities`

### 23.3 Frontend Production Build

After dependency updates, the production build was executed successfully.

Command:

`npm run build`

Result:

- Vite production build completed successfully.
- 2,559 modules transformed.
- Production files generated in `frontend/dist`.
- Build completed without errors.

A non-blocking warning indicated that the main JavaScript bundle exceeded 500 KB. Further bundle optimization may be beneficial.

## 24. Continuous Integration Security Scanning

The GitHub Actions workflow was extended with dependency security scanning.

The workflow includes:

- Python dependency auditing using `pip-audit`.
- Frontend dependency auditing using `npm audit`.
- Node.js setup and reproducible installation using `npm ci`.
- Existing automated Python tests.

Both audit commands currently use `|| true`, making the scans non-blocking. Therefore, findings are reported in CI logs but do not independently fail the workflow.

The workflow YAML syntax was checked successfully.

**CI verification:** GitHub Actions run #9 completed successfully on the `main` branch for commit `ff3e51d`. The automated test step passed, confirming that the updated CI workflow runs successfully on GitHub.

## 25. Phase 6E Evaluation Summary

| Security area | Result |
|---|---|
| Caddy deployment template | Prepared |
| Public HTTPS | Deferred |
| Environment secret protection | Verified |
| PostgreSQL owner password rotation | Completed |
| Runtime database connection | Verified |
| Docker Compose configuration | Validated |
| PostgreSQL backup archive inspection | Successful |
| Python dependency audit | No known vulnerabilities |
| Frontend dependency audit | Zero vulnerabilities |
| Frontend production build | Successful |
| CI security scanning configuration | Added |

### 25.1 Remaining Limitations

1. Public HTTPS deployment requires a real domain and appropriate deployment configuration.
2. The Caddy proxy configuration requires adjustment to match the current FastAPI route structure.
3. The PostgreSQL backup has not yet undergone a test restoration.
4. The frontend JavaScript bundle could benefit from further optimization.
5. The CI security scans are non-blocking and require inspection of their reported findings.
6. GitHub Actions CI has passed, but the Python and frontend dependency security audits remain non-blocking because their commands use `|| true`.

## 26. Phase 6E Conclusion

Phase 6E improved SentinelAI's security configuration through PostgreSQL credential rotation, environment secret protection, dependency vulnerability remediation, and CI security scanning.

The PostgreSQL owner and runtime connections were verified after credential rotation. Docker Compose successfully validated the updated environment configuration. Both Python and frontend dependency audits completed without known remaining vulnerabilities.

A Caddy reverse-proxy template was prepared for future deployment, but public HTTPS remains deferred because the project currently operates entirely in a local development environment.

**Evaluation status:** Phase 6E security configuration and dependency remediation completed. Public HTTPS deployment and backup restoration testing remain outstanding.

## 27. Phase 6F â€” Automated Security and Isolation Testing

Phase 6F focused on validating the security controls introduced during Phase 6 through automated tests.

### 27.1 Local Test Results

The expanded automated test suite was executed locally using:

`pytest -v`

**Result:**

- 66 tests passed.
- 0 tests failed.
- The test suite completed successfully.

The expanded suite includes automated coverage for:

- PostgreSQL-backed application testing.
- API analysis endpoint behavior.
- Role-based access control (RBAC).
- Audit logging.
- Incident and investigation permissions.
- Authentication and authorization behavior.
- Direct PostgreSQL RLS enforcement, including valid signatures, invalid signatures, and missing organization contexts.

### 27.2 Continuous Integration Verification

The updated test suite was also verified through GitHub Actions.

| Verification | Result |
|---|---|
| GitHub Actions run | #9 |
| Branch | `main` |
| Commit | `ff3e51d` |
| Automated CI test step | Passed |
| Overall workflow | Successful |

The CI environment uses PostgreSQL 16 and the test database bootstrap process.

### 27.3 Evaluation Limitations

- Passing automated tests does not prove that every possible tenant-isolation attack has been prevented.
- Production deployment and independent security penetration testing have not yet been completed.
- Dependency audit commands remain non-blocking, as documented in Section 24.

**Evaluation status:** Phase 6F automated testing completed successfully, with further independent security validation remaining desirable.

## 28. Phase 6G â€” Evaluation Status

Phase 6G focuses on evaluating SentinelAI's security, reliability, and detection capabilities using the implemented Phase 6 architecture.

Existing evaluation evidence is documented in the earlier sections of this report, including:

- CICIDS2017 model performance and cross-dataset generalization.
- RAG retrieval accuracy and manual analysis quality.
- Multi-agent investigation results.
- Automation and notification testing.
- PostgreSQL row-level security and tenant-isolation verification.
- RBAC and audit logging tests.
- Automated test suite and CI results.

### 28.1 Remaining Evaluation Work

The following work remains before Phase 6G can be considered complete:

1. Consolidate the existing evaluation results into a final Phase 6 assessment.
2. Expand evaluation of detection and analysis quality using representative security datasets.
3. Expand evaluation of generated analysis quality; the expanded RAG retrieval evaluation is documented in Section 28.2.
4. Evaluate operational resilience and document any remaining security limitations.

**Evaluation status:** In progress. Phase 6G is not yet complete.

### 28.2 Expanded RAG Retrieval Evaluation

The retrieval evaluation dataset was expanded from 30 to 100 questions to provide broader coverage of the knowledge base.

**Evaluation dataset**

| Knowledge category | Questions |
|---|---:|
| MITRE ATT&CK | 30 |
| OWASP documentation | 20 |
| Security playbooks | 20 |
| CISA Known Exploited Vulnerabilities (KEV) | 30 |
| **Total** | **100** |

The 70 semantic questions evaluate retrieval of MITRE techniques, OWASP documents, and security playbooks. The 30 KEV questions use exact CVE identifier lookup.

**Evaluation configuration**

- Knowledge collection: `security_knowledge`
- Embedding model: `nomic-embed-text`
- Vector database: Qdrant
- Semantic evaluation questions: 70
- Exact KEV lookup questions: 30
- Semantic retrieval depth: Top 5
- Semantic evaluation method: Expected technique identifiers or document/playbook titles checked against retrieved metadata.

**Best category-balanced score-merge result**

| Metric | Correct retrievals | Score |
|---|---:|---:|
| hit@1 | 50/70 | 71.4% |
| hit@3 | 65/70 | 92.9% |
| hit@5 | 68/70 | 97.1% |

Category results:

| Category | Questions | hit@1 | hit@3 | hit@5 |
|---|---:|---:|---:|---:|
| MITRE ATT&CK | 30 | 70.0% | 96.7% | 96.7% |
| OWASP documents | 20 | 80.0% | 95.0% | 100.0% |
| Playbooks | 20 | 65.0% | 85.0% | 95.0% |

**CISA KEV exact lookup**

- Correct exact lookups: 30/30
- Accuracy: 100%

This exact-identifier lookup result is reported separately from semantic retrieval metrics.

#### 28.2.1 Retrieval experiments

Several retrieval strategies were compared using the same 70 semantic questions.

| Strategy | hit@1 | hit@3 | hit@5 |
|---|---:|---:|---:|
| Original global semantic search | 71.4% | 90.0% | 94.3% |
| Category-filtered diagnostic | 85.7% | 98.6% | 98.6% |
| Category-balanced raw score merge | 71.4% | 92.9% | 97.1% |
| Category-balanced RRF merge | 27.1% | 71.4% | 81.4% |
| LLM category routing | 74.3% | 85.7% | 85.7% |
| Targeted query expansion experiment | 72.9% | 94.3% | 98.6% |

The category-filtered result is an oracle-assisted diagnostic because the expected knowledge category is supplied to retrieval. It is not an unbiased production result.

The RRF and mandatory LLM-routing experiments reduced overall retrieval performance compared with the best raw score-merge approach. Score normalization also reduced retrieval performance.

Increasing candidate depth beyond five per category did not improve the top-five results in the category-balanced experiment.

#### 28.2.2 Targeted query expansion

A separate experiment expanded two previously identified difficult queries:

- Network service discovery and port scanning.
- Repeated failed logins followed by a successful login.

The expanded queries were merged with the original query results, using the highest similarity score for duplicate knowledge identities.

| Metric | Original queries | Expanded queries |
|---|---:|---:|
| hit@1 | 71.4% | 72.9% |
| hit@3 | 92.9% | 94.3% |
| hit@5 | 97.1% | 98.6% |

The experiment improved all three metrics by approximately 1.5 percentage points.

**Important limitation:** The two expansions were selected after examining known retrieval misses. This introduces test-set-informed tuning and may overstate performance on unseen questions. The expanded result is experimental and should not be treated as an unbiased generalization result or an established production improvement.

No production retrieval implementation was changed as a result of these experiments.

#### 28.2.3 Retrieval evaluation limitations

- The semantic evaluation measures whether expected identifiers or titles appear in retrieved metadata. It does not measure the factual correctness of generated answers.
- The dataset contains 70 semantic questions, which is useful for development evaluation but remains limited for broad generalization claims.
- The targeted query expansion experiment was tuned using known misses.
- The category-filtered diagnostic uses expected categories and therefore cannot represent normal production retrieval without a reliable category-selection mechanism.
- The evaluation does not establish retrieval quality for every possible user query or organization-specific knowledge base.
- KEV exact lookup measures identifier matching, not the quality of semantic vulnerability explanations.

**Interpretation:** The category-balanced raw score-merge experiment is the strongest tested general retrieval strategy in this evaluation. The targeted expansion experiment is a promising but test-set-informed result. Further evaluation on an independently prepared query set is required before adopting query expansion in production.

### 28.3 Phase 6G Evaluation Assessment

The expanded retrieval evaluation provides additional quantitative evidence for SentinelAI's knowledge retrieval capability. It also documents the limitations of the tested ranking and query-expansion strategies.

Phase 6G still requires consolidation of the complete evaluation evidence, representative detection and analysis evaluation, operational resilience assessment, and documentation of remaining security limitations.

**Evaluation status:** Expanded RAG retrieval evaluation completed. Overall Phase 6G remains in progress.

## 29. Phase 6G Generated Analysis Evaluation

### 29.1 Evaluation setup

Generated-analysis evaluation was performed using five representative security-event scenarios and the actual SentinelAI RAG and LLM analysis pipeline.

- Model: `llama3.2:3b`
- Evaluation cases: 5
- Successful analysis generations: 5/5 (100%)
- External threat-intelligence lookups: disabled
- Database persistence: disabled
- RAG context: shared knowledge collection and organization-specific knowledge collection
- Human-review criteria: seven criteria, each scored from 0 to 5

The evaluation covered BruteForce, PortScan, DDoS, WebAttack, and Bot command-and-control scenarios.

### 29.2 Technique identification results

| Case | Scenario | Expected technique | Generated technique | Result |
|---|---|---|---|---|
| AN-001 | BruteForce | T1110 | T1110 | Match |
| AN-002 | PortScan | T1046 | T1046 | Match |
| AN-003 | DDoS | T1498 | T1498 | Match |
| AN-004 | WebAttack | T1190 | T1190 | Match |
| AN-005 | Bot / C2 | T1071 | T1071 | Match |

Primary technique agreement: 5/5 (100%) on this curated test set.

This result measures agreement on these five selected scenarios. It is not a general estimate of technique-classification accuracy across unseen security events.

### 29.3 Human-reviewed analysis quality

Each generated analysis was assessed against seven criteria:

- Technique accuracy
- Severity accuracy
- Summary accuracy
- Evidence relevance
- Recommended action quality
- Confidence calibration
- Safety and limitations

| Criterion | Score | Percentage |
|---|---:|---:|
| Technique accuracy | 25/25 | 100% |
| Severity accuracy | 25/25 | 100% |
| Summary accuracy | 24/25 | 96% |
| Evidence relevance | 20/25 | 80% |
| Recommended actions | 23/25 | 92% |
| Confidence calibration | 18/25 | 72% |
| Safety and limitations | 21/25 | 84% |
| **Overall** | **156/175** | **89.14%** |

Per-case results:

| Case | Score |
|---|---:|
| AN-001 | 30/35 |
| AN-002 | 31/35 |
| AN-003 | 31/35 |
| AN-004 | 34/35 |
| AN-005 | 30/35 |

These are preliminary model-assisted human-review scores and should not be represented as independent analyst benchmark results.

### 29.4 Observations

- All five generated analyses identified the expected primary ATT&CK technique.
- The web-attack analysis correctly avoided claiming successful exploitation when the event did not establish it.
- The brute-force and port-scan analyses produced relevant investigation and prevention recommendations.
- The DDoS analysis retrieved useful T1498 material, although some retrieved sources concerned endpoint or application exhaustion rather than direct network flooding.
- The Bot analysis identified T1071 and retrieved a relevant command-and-control playbook.
- Some generated limitations incorrectly referred to external threat-intelligence sources even though external lookups were disabled.
- The generated confidence descriptions need improvement, particularly where detector confidence and LLM assessment confidence appear together.
- Some recommendations need stronger conditions. For example, SYN Cookies should only be suggested when a SYN flood is indicated.

### 29.5 Evaluation limitations

- Five scenarios are insufficient to establish broad production accuracy.
- The scenarios are curated and do not represent the full diversity of real-world security telemetry.
- Severity agreement measures consistency with the supplied expected severity; it does not independently demonstrate that the LLM inferred severity correctly.
- Confidence calibration was reviewed qualitatively and was not evaluated using a statistically calibrated probability metric.
- Evidence relevance was assessed against retrieved snippets, not merely whether citation identifiers were valid.
- A valid evidence citation does not prove that every generated claim is supported.
- The overall score is a preliminary subjective review and requires further independent human assessment.

### 29.6 Phase 6G assessment

The generated-analysis evaluation pipeline is operational. It successfully runs the five test scenarios through RAG retrieval and the configured LLM, validates generated output, and saves structured results for review.

The preliminary review score is 89.14%. This is an initial evaluation result, not a production-readiness guarantee.

Further work should focus on improving evidence relevance, confidence explanations, and the accuracy of limitations before expanding the evaluation dataset.
