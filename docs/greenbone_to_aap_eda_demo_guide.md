# Greenbone OpenVAS to Event-Driven Ansible (EDA) Remediation Demo

This repository automates vulnerability discovery and remediation between **Greenbone Community Edition** (`greenbone-scanner-01`) and **Red Hat Ansible Automation Platform (AAP)** (`aap.samboxaws.org`).

## Architecture Overview

1. **Greenbone Scanner (`greenbone-scanner-01`)**: Runs vulnerability scans against target hosts (e.g., `win2022-01`).
2. **Forwarder Service (`greenbone-aap-forwarder.service`)**: Executes `/usr/local/bin/forward_greenbone_to_aap.py` to poll Greenbone via `gvm-cli` / GMP, extract host findings (CVEs, KBs, severity, and remediation text), and forward new reports to the AAP EDA Event Stream.
3. **AAP Event-Driven Ansible (EDA)**: Receives the webhook payload, matches affected hosts against the rulebook, and launches the **Windows CVE Remediation** Job Template with host-specific `limit` and extra variables (`greenbone_findings`, `strict_kb_filter_from_job_template`).

---

## 1. Initiate a Greenbone Scan

### Option A: Via the Greenbone Web UI (Recommended)

1. Open **`https://greenbone.samboxaws.org`** in your browser *(include `https://` explicitly)*.
2. Log in with your Greenbone admin credentials.
3. Navigate to **Scans -> Tasks**.
4. Locate your target task (for example, the Windows scan targeting `win2022-01`) and click the **Start** (play) icon under **Actions**.
5. Monitor the **Status** column until it reaches **Done**.

> **Note:** Once the scan finishes, the forwarder timer automatically picks up the completed report and forwards it to EDA.

### Option B: Trigger a Scan from the Scanner CLI (`gvm-cli`)

SSH into `greenbone-scanner-01` and start an existing task by its Task UUID:

```bash
# List available tasks and copy the Task UUID
sudo -u gvm gvm-cli socket --gmp-username admin --gmp-password '<GVM_PASSWORD>' \
  --xml "<get_tasks/>" | xmllint --format - | grep -E "id=|name>"

# Start the task
sudo -u gvm gvm-cli socket --gmp-username admin --gmp-password '<GVM_PASSWORD>' \
  --xml "<start_task task_id='<TASK_UUID>'/>"
```

---

## 2. Manually Re-Send the Last Report to EDA

Because `/usr/local/bin/forward_greenbone_to_aap.py` records processed report UUIDs in `/var/lib/greenbone-forwarder/sent_reports.json` to prevent duplicate remediation runs, clear the latest report ID before manually triggering the service.

### Step 1: Remove the Latest Report UUID from State Tracking

SSH into `greenbone-scanner-01` and inspect `/var/lib/greenbone-forwarder/sent_reports.json`:

```bash
sudo cat /var/lib/greenbone-forwarder/sent_reports.json
```

* **To re-send only the most recent report:** Edit the file (`sudo vi /var/lib/greenbone-forwarder/sent_reports.json`) and remove the last report UUID entry (ensuring valid JSON remains).
* **To reset all tracked reports (demo reset):**
  ```bash
  echo "[]" | sudo tee /var/lib/greenbone-forwarder/sent_reports.json
  ```

### Step 2: Run the Forwarder Service Manually

Trigger the systemd oneshot service and follow the logs:

```bash
sudo systemctl start greenbone-aap-forwarder.service
sudo journalctl -u greenbone-aap-forwarder.service -n 30 --no-pager
```

**Expected Result:**
* The journal logs show the report being parsed and posted (`HTTP 200` / `202`) to the AAP EDA Event Stream.
* In AAP (**Automation Decisions -> Rulebook Activations**), the activation records a matched event.
* In AAP (**Automation Execution -> Jobs**), the **Windows CVE Remediation** playbook launches against the target host.

---

## 3. Optional: Send a Synthetic KB Event for Live Patch Testing

If a scan returns only configuration/hardening advisories (no missing Windows KBs), you can verify the `win_updates` remediation path by posting a synthetic finding directly to the EDA Event Stream:

```bash
curl -k -X POST "<EDA_EVENT_STREAM_URL>" \
  -H "Authorization: Bearer <EDA_EVENT_STREAM_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "report_id": "demo-kb-test-001",
    "task_name": "Demo KB Verification",
    "target_hosts": ["win2022-01"],
    "findings": [
      {
        "target_host": "win2022-01",
        "nvt_name": "Microsoft Windows Security Update Verification",
        "severity": "7.5",
        "cves": ["CVE-2026-0001"],
        "kbs": ["KB5000000"],
        "solution": "Install KB5000000"
      }
    ]
  }'
```

---

## Quick Troubleshooting

| Symptom | Check / Resolution |
| :--- | :--- |
| `greenbone.samboxaws.org` times out in browser | Ensure the URL starts with `https://` (port `80` is closed; Nginx listens on `443`). |
| Forwarder runs but skips the report | Confirm the report UUID was removed from `/var/lib/greenbone-forwarder/sent_reports.json` and that the scan status is **Done**. |
| EDA receives event but job does not launch | Verify the hostname in the Greenbone payload (e.g., `win2022-01`) matches the inventory hostname in AAP (`Automation Execution -> Infrastructure -> Inventories`). |
| AAP job runs with no updates installed | Check `strict_kb_filter_from_job_template` in the Job Template survey/extra vars; when `true`, only KBs explicitly listed in the Greenbone report are installed. |