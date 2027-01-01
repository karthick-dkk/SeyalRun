# Compliance (SeyalRun 4.3)

Status: 4.3.0-alpha.1. Python and Rust, with pages in the console. Management records come in alpha.2.

One page, **Compliance → Frameworks**, shows where the fleet stands against CIS benchmarks
(Level 1 and Level 2), PCI DSS 4.0.1, ISO/IEC 27001:2022 and SOC 2.

It collects evidence. It does not certify anything, and a green control here is not an auditor's opinion.

## Mapping
- A result file carries each rule's own references. Checked on real scans (OpenSCAP 1.3.9, SCAP Security Guide
  0.1.83, Ubuntu 24.04 and RHEL 9 content): CIS sections, PCI DSS 4 and ISO 27001:2013 numbers are in `--results`
  and `--results-arf` alike. The URLs differ between content versions, so they are matched by pattern.
  `cisecurity.org/controls/` is the CIS Controls, another standard, and is ignored.
- SCAP Security Guide has no reference for ISO 27001:2022 or SOC 2. The catalog maps the 2013 controls a Linux rule
  can speak to onto 2022 numbers, and a small set of rules directly onto SOC 2 criteria. Both are SeyalRun's own judgement.
- References are stored as the file gives them and mapped when a page is read, so a better mapping in a later
  version also applies to scans that are already imported.
- PCI DSS 3.2.1 references are ignored: that version is retired.
- Control titles are our own short wording next to the public number. The text of CIS, PCI DSS and ISO standards is
  licensed and is not shipped.

## Frameworks
- **PCI DSS 4.0.1, ISO/IEC 27001:2022, SOC 2:** the catalog in `core/libs/compliance/catalog.json`. Each control
  is `partial` (a scan can support it) or `manual` (no scan can). PCI requirements are grouped at x.y.
- **CIS:** every scanned CIS profile is a framework of its own (`cis:UBUNTU_24-04:cis_level2_server`), and its
  controls are its rules. Section numbers mean different things in different benchmarks. The level comes from the
  profile title: RHEL 9's Level 2 Server profile has the id `cis`.

## Scope
`PUT /frameworks/{key}/scope` names host groups (child groups included). Without groups, a standard covers every
enabled Linux host, and a CIS profile covers the hosts that were scanned with it.

## Status rules
A rule that two current scans of a host both report counts once, from the newer scan. Then, per control:

| Status | When |
|---|---|
| `failing` | a mapped rule fails on any host in scope |
| `not_assessed` | no host in scope has a result |
| `incomplete` | a host in scope has no result, an unfinished one, or one older than 90 days |
| `needs_review` | every scan is clean, but the control is `partial` or `manual`: a person has to confirm it |
| `passing` | every host in scope passes a control that a scan can prove (CIS rules) |
| `not_applicable` | the rules apply to none of the hosts. A `partial` control goes to `needs_review` instead: that no rule applied does not say that the control does not |

The score is passing / applicable controls. `not_assessed`, `incomplete` and `needs_review` count against it.
Until attestations arrive (alpha.2), PCI DSS, ISO 27001 and SOC 2 controls stop at `needs_review`, so their score stays 0.

## Importing a scan
On the host, with SCAP Security Guide content:

```sh
sudo oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_cis_level2_server \
  --results results.xml /usr/share/xml/scap/ssg/content/ssg-ubuntu2404-ds.xml
```

Exit code 2 means that some rules failed, not that the scan did. `--results` and `--results-arf` both work.
One file is one scan of one host. The same file again changes nothing; an older scan never replaces a newer one;
the last five scans per host and profile are kept, and a file older than those five is refused (409).
The import warns when the file names another host. Remove a wrong one under **Scans**: an earlier scan then counts again.
A result file may be up to 64 MB.

## API (`/api/v1/posture/compliance`, module `compliance`)

| Route | Who |
|---|---|
| `GET /frameworks`, `GET /frameworks/{key}`, `GET /frameworks/{key}/controls/{id}` | posture GET, narrowed to visible hosts |
| `GET /benchmarks?host_id=` | same |
| `POST /benchmarks/import` (`file`, `host_id`) | fleet admin |
| `DELETE /benchmarks/{run_id}` | fleet admin |
| `PUT /frameworks/{key}/scope` (`group_ids`) | fleet admin |

Every write records a critical audit row first and is refused when the audit log cannot be written.

## Plan
- **alpha.1 (this one):** the above.
- **alpha.2, management:** control owners, applicability with a justification, attestations with evidence and an end
  date, exceptions that a second admin approves and that expire, snapshots and CSV export.
- **alpha.3:** SeyalRun runs `oscap` on the hosts itself. 4.3 is not stable without it: one upload per host does not suit a fleet.
- Later: SeyalRun's own evidence (server policy, open critical findings, MFA, audit chain), CIS-CAT import, custom benchmarks.
