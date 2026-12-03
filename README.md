# RdpPatch (`rdpp`)

Enables multiple concurrent RDP sessions on Windows by patching `termsrv.dll`.

> **Disclaimer:** multiple concurrent RDP sessions on a client edition of Windows
> (Home/Pro) are outside Microsoft's licensing terms. Use only on machines you own
> and for personal/family use.

## Supported Windows versions

- Windows 11 24H2
- Windows 11 23H2 / 22H2 / 21H2
- Windows 10 (1809 and later)
- Windows 8.1

## Usage

Run from an elevated terminal:

```
rdpp            # apply the patch
rdpp --check    # read-only inspection
rdpp --no-sfc   # skip the SFC restore step
rdpp --help     # show usage
```

After a successful patch, verify with `rdpp --check`. Re-apply only after a Windows
update.

Concurrent sessions are capped by `SlMaxUserSessions` in `Program.cs` (default `4`).

## Development notes

Developed with the help of AI coding agents. 
Everything is designed, reviewed and tested by the project's human maintainer.

We encourage everyone to use AI for their own purposes.
The means of production should belong to the people.
Fight corporate control of technology, not our right to use it.
