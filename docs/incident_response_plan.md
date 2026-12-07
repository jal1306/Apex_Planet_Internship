# Incident Response Plan (Training Simulation)

## Purpose
Demonstrate a repeatable defensive response to suspicious web application activity.

## Workflow
1. **Detection:** identify suspicious patterns in uploaded access/application logs.
2. **Analysis:** review timestamps, source, endpoint, repeated behavior and surrounding events.
3. **Containment:** document a proposed temporary restriction. This project does not alter firewall rules.
4. **Eradication:** document the code/configuration change, such as parameterized SQL queries.
5. **Recovery:** retest application functionality and security controls in the lab.
6. **Lessons Learned:** record root cause, control gaps, owners and preventive monitoring.

## Evidence to retain
- Original log file and hash (if available).
- Alert details and timestamps.
- Analyst notes and decision rationale.
- Change/retest evidence.
- Final incident status.

All provided sample events are fictional training data. Use privacy-safe logs and do not upload secrets or personal data.
