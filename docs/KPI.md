# Airlock Imaging Exchange — Indicators

Status: v1.0, 2026-12-03 (M9). For the head of department and hospital
management. All indicators are **aggregated**; none contains personal or
health data. Shown on the staff site at *Indicators* (`head`, `auditor`), month by
month, with a CSV download (audited); `airlock-admin indicators [--month YYYY-MM]` prints
the same CSV for the monthly report (default: the previous month).

Computed now: K1–K3, K6–K8, K12–K16, K18, K19, K22, K24, and E1 (ROeID identities linked).
K3 uses each account's last sign-in, so for past months it is a lower bound. Not computed:
K4, K5, K9–K11, K17, K20, K21, K23, K25, K26 (other sources: monitoring, the incident log,
desk counts before go-live).

## 1. Service and adoption

| # | Indicator | Definition | Target (initial) |
|---|---|---|---|
| K1 | Online share | Requests served online ÷ all requests (online + desk) | ≥ 50 % after 6 months |
| K2 | Ticket uptake | Tickets redeemed ÷ tickets issued (30-day window) | ≥ 40 % |
| K3 | Active representatives | Requesters with ≥ 1 login in the month | trend |
| K4 | Preview vs download | Requests with preview only / download only / both | trend |
| K5 | CDs avoided | Desk CDs this month vs same month before go-live | − 50 % after 12 months |

## 2. Timeliness and compliance

| # | Indicator | Definition | Target |
|---|---|---|---|
| K6 | Time to ready | Median and 90th percentile, approved → pack/preview ready | median < 30 min (online tier) |
| K7 | Statutory deadline | Requests closed within 1 month ÷ all closed | 100 % |
| K8 | Overdue | Requests open beyond the due date | 0 |
| K9 | Report gate waiting | Median days, study complete → report final → released | trend, by department |
| K10 | Exceptions | Releases without report, by reason category | trend; reviewed monthly |
| K11 | Holds | Holds placed / lifted; median duration | trend |

## 3. Uploads and ingest

| # | Indicator | Definition | Target |
|---|---|---|---|
| K12 | Uploads by channel | Patient / link / provider / desk CD | trend |
| K13 | Automatic import rate | Automatic ÷ provider uploads | ≥ 70 % |
| K14 | Review queue age | Median and max age of pending reviews | median < 2 working days |
| K15 | Rejections | Rejected uploads by reason | trend |

## 4. Quality and safety

| # | Indicator | Definition | Target |
|---|---|---|---|
| K16 | Withdrawals | Studies withdrawn after a patient/study correction | trend; each one reviewed |
| K17 | Incidents | Security or privacy incidents (any severity) | 0 serious |
| K18 | Third-party releases | By legal-basis category; with dual approval | trend |
| K19 | Restrictions | Active restrictions; new this month | trend |

## 5. Support and operations

| # | Indicator | Definition | Target |
|---|---|---|---|
| K20 | Support contacts | Calls/emails to radiology about Airlock per 100 requests | < 10 |
| K21 | Availability | Portal uptime in working hours | ≥ 99 % |
| K22 | Job failures | Failed jobs ÷ all jobs | < 1 % |
| K23 | Abuse signals | Rate-limit blocks, banned IPs, SMS budget use | trend |
| K24 | SMS cost | SMS sent and cost per month | within budget |

## 6. Staff workload

| # | Indicator | Definition |
|---|---|---|
| K25 | Desk time | Tickets issued, identity checks, CD exports and ingests per desk per day |
| K26 | Review time | Uploads reviewed, identity documents verified, exceptions decided per week |

K20 is counted by radiology staff with a one-click "Airlock support contact"
counter in the back-office (no details recorded).
