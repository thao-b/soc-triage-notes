# Windows Event ID Cheat Sheet

Five events I look for first when triaging a Windows host. Each one was reproduced in my isolated malware lab (Windows 11, FLARE-VM).

| ID | Log | Meaning | Check first |
|---|---|---|---|
| 4624 | Security | Successful logon | Logon type, account, source IP |
| 4625 | Security | Failed logon | Sub Status, account, source IP |
| 4688 | Security | Process created | Process name, parent (Creator Process Name), command line |
| 7045 | System | Service installed | Service name, file path, account |
| 4104 | PowerShell/Operational | Script block ran | Script text |

## Logon types (4624 and 4625)

| Type | Meaning |
|---|---|
| 0 | System (startup) |
| 2 | Interactive (at the keyboard, or `runas`) |
| 3 | Network (file shares, for example) |
| 4 | Batch (scheduled tasks) |
| 5 | Service |
| 7 | Unlock |
| 10 | Remote interactive (RDP) |

**Lab baseline:** 1,028 successful logons: type 5 = 907 (88%), type 2 = 93, type 4 = 15, type 0 = 13. No type 3 or type 10, as expected on an isolated VM.

## Sub Status codes (4625)

| Code | Meaning | May point to |
|---|---|---|
| 0xC0000064 | User does not exist | Username guessing |
| 0xC000006A | Correct username, wrong password | Password guessing, or a typo |
| 0xC0000234 | Account locked out | Repeated failures |

**Lab example:** `runas /user:fakeuser cmd` produced a 4625 with Sub Status 0xC0000064, because the account does not exist.

## Parent and child processes (4688)

Read Creator Process Name, not Creator Process ID. The ID is a temporary number that Windows reuses.

**Lab example:** `cmd.exe /c whoami` run from PowerShell gave `powershell.exe` > `cmd.exe` > `whoami.exe`. The parent of `whoami.exe` was `cmd.exe`.

## Why attackers install services (7045)

- **Persistence:** a service can start at every boot (MITRE ATT&CK T1543.003).
- **Privilege:** services can run as SYSTEM.
- **Remote execution:** tools like PsExec install a service on the target (T1569.002).

## Logging that must be turned on

- 4688 needs the Process Creation audit policy. Command lines need a separate setting.
- 4104 needs Script Block Logging for full coverage.

## Queries

```powershell
# Latest failed logons
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 3 | Format-List TimeCreated,Message

# Count successful logons by type
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624} | Group-Object {$_.Properties[8].Value} | Sort-Object Count -Descending | Select-Object Count,Name
```
