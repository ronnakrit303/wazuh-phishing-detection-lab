# SIEM Alert Analysis Lab (Phishing Detection with Wazuh)

A hands-on Security Operations (SOC) lab project demonstrating how to deploy **Wazuh SIEM**, onboard endpoints, collect **Postfix SMTP logs**, and build a **custom phishing detection rule** mapped to **MITRE ATT&CK**.

This project simulates a phishing email delivery attempt from an attacker host (Kali Linux) to a victim endpoint (Ubuntu Desktop), validating end-to-end visibility across the full detection lifecycle.

## Detection Pipeline
1. Log ingestion (Postfix and endpoint telemetry)
2. Event decoding
3. Correlation rule matching
4. Alert generation
5. Drilldown investigation
6. MITRE ATT&CK technique mapping


---

## Key Features

-  Wazuh SIEM deployment on Ubuntu Server (Manager and Dashboard)
-  Endpoint onboarding using Wazuh Agent (Ubuntu Desktop)
-  SMTP/Postfix log monitoring and parsing (decoder: `postfix`)
-  Custom phishing detection rule (Rule ID `200000`)
-  Alert escalation (Level 10) and classification (`attack`, `phishing`)
-  MITRE ATT&CK mapping: **T1566.002 - Spearphishing Link**
-  Full incident documentation: timeline, evidence, response, recommendations

---

## Objectives

1. Build an enterprise-style lab environment suitable for SOC/Blue-Team learning
2. Validate that Wazuh can detect and classify phishing-related SMTP activity
3. Demonstrate analyst workflow: alert triage, drilldown, investigation, case closure
4. Produce professional documentation & evidence for portfolio / internship applications

---

## Lab Architecture

### Roles
- **Kali Linux** - attacker simulation (phishing email sender)
- **Ubuntu Desktop** - victim endpoint (receives email and user clicks link)
- **Ubuntu Server** - Wazuh SIEM server (Manager and Dashboard)

### Network (VirtualBox Host-only)
| Machine | Role | IP |
|--------|------|----|
| Ubuntu Server | Wazuh SIEM | `192.168.56.104` |
| Ubuntu Desktop | Victim and Wazuh Agent | `192.168.56.101` |
| Kali Linux | Attacker | `192.168.56.102` |

---

## Threat Scenario

Simulated attack chain:

1. Kali sends a phishing email via SMTP to Ubuntu Desktop (`mailutils`)
2. Ubuntu receives email in mailbox
3. User opens email and clicks phishing link (`https://homelab/login`)
4. Postfix logs are generated on the endpoint
5. Wazuh Agent forwards logs to SIEM
6. Custom rule triggers alert (Level 10)
7. Alert is mapped to MITRE ATT&CK and investigated via drilldown

---

## MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|-------|-----------|----|
| Initial Access | Spearphishing Link | **T1566.002** |

---

## Detection Logic

### Baseline Log Visibility
Wazuh detects normal Postfix activity (e.g., delivery status).

Example baseline rule:
- Rule ID: `100502` - `Postfix mail delivered successfully`

### Custom Rule (Phishing Detection)
A custom rule was added to `/var/ossec/etc/rules/local_rules.xml`:

```xml

<group name="phishing,postfix,local">

  <rule id="200000" level="10">
    <if_group>postfix</if_group>
    <match>client=kali</match>

    <description>Suspicious SMTP email received from Kali host</description>

    <mitre>
      <id>T1566.002</id>
    </mitre>

    <group>attack,phishing</group>
  </rule>


</group>
