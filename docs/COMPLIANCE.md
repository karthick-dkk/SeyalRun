# Compliance (SeyalRun 4.3)

Status: 4.3.0. Python and Rust, with pages in the console.

One page, **Compliance → Frameworks**, shows where the fleet stands against CIS benchmarks
(Level 1 and Level 2), PCI DSS 4.0.1, ISO/IEC 27001:2022 and SOC 2, and holds the management
records an auditor asks for: owners, attestations, exceptions, "not applicable" decisions and snapshots.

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
| `accepted` | the control is `failing` or `incomplete`, and an approved exception is in force |

The score is passing / applicable controls. Everything else counts against it, `accepted` too.
Every control also carries `scan_status`: what the scans alone say, before the decisions below.

## Decisions
| Kind | On | Effect while in force | Second admin |
|---|---|---|---|
| `owner` | every control and CIS rule | none: who answers for it | no |
| `attestation` | standards | `needs_review` and `not_assessed` become `passing`. Needs evidence. Never changes `failing` or `incomplete` | no |
| `exception` | every control and CIS rule | `failing` and `incomplete` become `accepted` | **yes** |
| `not_applicable` | standards | the control leaves the score | **yes** |

- A decision that can take a failing control off the list needs a second admin. Nobody can approve their own request, so a
  site with one admin cannot use these two. Changing the hosts a framework applies to and deleting a scan can do it too:
  one admin may do those, both are in the audit log, and a snapshot shows the hosts and scans it was made from.
- The hosts in scope follow the host groups in the inventory. A host that leaves a group, or a group that is deleted, takes
  its results out of the framework, failures included. Compare the hosts in scope with the last snapshot.
- Where a framework is limited to host groups without any host, an attestation counts only on controls that need no scan.
- Somebody who sees only some of the hosts sees that a decision exists, by whom and until when, but not its words.
- All but an owner end on a day at most 366 days ahead (UTC, inclusive). After it they stop counting by themselves.
- A new decision replaces the one of the same kind; an approved one stays in force until its successor is approved.
  Nothing is deleted: the control keeps its history.
- A snapshot stores a framework as it is: controls, decisions, hosts in scope and the scans used with their SHA-256.
  There is no route to change or delete one. The console exports a framework or a snapshot as CSV, a snapshot also as JSON.

## Scans run by SeyalRun
**Scans → Scan now** scans the hosts and host groups you pick; **Set a schedule** does it every 1 to 90 days at a given
hour. The schedule is off until an admin saves one, and it runs in the name of whoever saved it last.
That name grants nothing: when that person is no longer an admin, the scans go on, but without an admin's approval waiver.
SeyalRun installs nothing on the host. Each host needs:

- an enabled Linux entry in the inventory with a credential that can become root;
- OpenSCAP: `openscap-scanner` (`libopenscap8` on Ubuntu 22.04, `openscap-utils` on SLES);
- the SCAP Security Guide file made for exactly its distribution and release, in `/usr/share/xml/scap/ssg/content`, where only
  root can change it (it decides what root runs). On RHEL, Rocky, Alma and Oracle Linux the package `scap-security-guide`
  has it. **Ubuntu 22.04 and 24.04, Debian 12 and 13 need no file**: their packages have no fitting CIS profile, so
  SeyalRun ships the content and sends it with the scan.

Shipped content is SCAP Security Guide 0.1.83 (BSD-3-Clause), unchanged, in `app/content/ssg` of automation-service with a
manifest of its source and checksums. A file on the host that has the wanted profile is used first. Otherwise the shipped
one is unpacked into the scan's own root-only folder, checked against its SHA-256 and removed after the scan. The job
output says which content was used. New content comes with a SeyalRun release.

The guide's checks run as root, and some of them are small shell scripts that OpenSCAP unpacks in `/tmp`. Where `/tmp` is
mounted `noexec` (CIS asks for that), those few rules end as "error", so the host counts as incomplete and not as compliant:
two rules on Ubuntu 24.04. Check them by hand.

If something is missing, the scan ends without a result and says what. It never falls back to the content of a related
distribution: on Rocky 9 the RHEL 9 file reports every rule as not applicable and looks like a clean run.

- posture-service asks for a scan of one host at one level; automation-service runs its own fixed script over SSH. Nobody
  can pass a command, a profile or a path.
- The scan goes on when the connection drops, and SeyalRun picks it up again. At most 5 hosts are scanned at a time, with
  low priority on the host, for at most 90 minutes each; a scan without an answer after 3 hours has failed.
- The approval rules for an admin's own runs apply. Where they make production hosts wait for approval, each scheduled scan
  of such a host waits too. Reject it under **Approvals** to take it back; **Cancel** is for scans that are not handed over yet.
- The result is checked (size, SHA-256, level, and that any rule applied at all) and stored like an imported one. Then
  it is removed from the job's output. The host keeps its copy in `/var/lib/seyalrun/ops` (root only) until a later scan clears it.
- `scan-*` runs appear in the job history as "System · CIS Benchmark Scan". The template cannot be started by hand.

## Importing a scan
Still there for hosts that SeyalRun cannot reach. On the host, with SCAP Security Guide content:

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
| `POST /frameworks/{key}/controls/{id}/records` (`kind`, `text`, `evidence`, `valid_until`) | fleet admin |
| `GET /records?state=pending`, `POST /records/{id}/decision` (`approve`, `note`), `DELETE /records/{id}` (ends it) | fleet admin |
| `GET` and `POST /frameworks/{key}/snapshots` (`note`), `GET /snapshots/{id}` | fleet admin |
| `GET /benchmarks?host_id=` | same as the first row |
| `POST /benchmarks/import` (`file`, `host_id`) | fleet admin |
| `DELETE /benchmarks/{run_id}` | fleet admin |
| `GET /scans` | same as the first row |
| `POST /scans` (`host_ids`, `group_ids`, `level` 1 or 2), `DELETE /scans/{id}` (one that has not started) | fleet admin |
| `GET` and `PUT /schedule` (`enabled`, `level`, `group_ids`, `every_days`, `hour`) | fleet admin |
| `PUT /frameworks/{key}/scope` (`group_ids`) | fleet admin |

Every write records a critical audit row first and is refused when the audit log cannot be written.

## Plan
- **alpha.1:** frameworks, decisions, snapshots and the import.
- **alpha.2:** SeyalRun runs the scans itself, on demand and on a schedule.
- **rc.1:** SeyalRun ships the content for Ubuntu and Debian.
- Later: SeyalRun's own evidence (server policy, open critical findings, MFA, audit chain), CIS-CAT import, custom benchmarks.
