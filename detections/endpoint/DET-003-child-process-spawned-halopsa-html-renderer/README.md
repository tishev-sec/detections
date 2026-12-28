---
id: DET-003
title: Child process spawned by HaloPSA HTML renderer wkhtmltoimage
platform: Microsoft Defender XDR
data_source: DeviceProcessEvents
attack: [T1059.001, T1059.003, T1190]
status: experimental
date: 2026-12-28
linkedin: https://lnkd.in/p/dbVqE3dv
---

# DET-003 · Child process spawned by HaloPSA HTML renderer wkhtmltoimage

## The idea

Detection engineering takeaway: Don't hunt HaloPSA exploitation by its user agent. Hunt what the
HTML renderer spawns instead.

Detects a child process of wkhtmltoimage.exe, the HTML-to-image converter bundled with HaloPSA.
The public Halo2Shell exploit injects a payload into an email template preview, which makes the
renderer launch cmd.exe and a staged PowerShell script.

Source: [Huntress](https://www.huntress.com/blog/halo2shell-halopsa) (2026-12-28).

## Detection logic

| | |
|---|---|
| **Data source** | `DeviceProcessEvents` (Microsoft Defender XDR) |
| **Severity** | **High** as written |
| **Schedule** | Run every 1h, lookback 1h (or as a custom detection in Defender XDR) |

Files:

- [`sentinel.kql`](sentinel.kql): Defender XDR / Sentinel query generated from the Sigma rule
- [`rule.yml`](rule.yml): Sigma version

## MITRE ATT&CK

- [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [T1059.003 Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/)
- [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)

## False positives and tuning

- Another application that bundles wkhtmltoimage.exe and starts a helper from it.
- Console host and Windows Error Reporting are already excluded.
- Run it over 30 days of history first.
- If another product triggers it, exclude that exact child image and parent path, not the parent name.
- To raise priority, require w3wp.exe as the grandparent or a cmd.exe or powershell.exe child.

## How to test

On a lab machine with Defender for Endpoint, reproduce the behaviour described above and run
`sentinel.kql`. Expect one `DeviceProcessEvents` row per matching event.

## References

- [Public "Halo2Shell" Exploit Gives Unauthenticated Attackers SYSTEM Access on HaloPSA Servers | Huntress](https://www.huntress.com/blog/halo2shell-halopsa)
- [Halo Takes Its Entire Hosted PSA Platform Offline After a No-Login Exploit for HaloPSA Goes Public](https://thehackernews.com/2026/12/halo-takes-its-entire-hosted-psa.html)
- [Halo2Shell could compromise Windows servers](https://fieldeffect.com/blog/halo2shell-could-compromise-windows-servers)
