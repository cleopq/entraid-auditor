# Entra ID Security Auditor

A PowerShell script that audits a Microsoft Entra ID tenant for common identity security risks and generates a styled HTML report. Built using the Microsoft Graph PowerShell SDK.

## What It Checks

1. **Privileged Role Members** — finds all active administrative roles (e.g. Global Administrator, User Administrator) and lists every user assigned to them, grouped by member so multi-role users appear in a single row.
2. **Risky Password Policies** — flags accounts with weakened password policies (`DisablePasswordExpiration`, `DisableStrongPassword`).
3. **Password Never Expires** — identifies accounts with password expiration disabled, and optionally lets an admin bulk-remediate them interactively (with a Y/N confirmation before any changes are made).

All results are compiled into a single styled HTML report and opened automatically when the script finishes.

## Requirements

- PowerShell 5.1+ (or PowerShell 7+)
- [Microsoft Graph PowerShell SDK](https://learn.microsoft.com/en-us/powershell/microsoftgraph/installation) (`Install-Module Microsoft.Graph`)
- An Entra ID tenant with an app registration (for `TenantId` / `ClientId`)
- Delegated or application permissions: `Directory.Read.All`, `User.ReadWrite.All`

## Usage

```powershell
.\EntraAudit.ps1 -TenantId "<your-tenant-id>" -ClientId "<your-client-id>"
```

### Parameters

| Parameter | Required | Default | Description |
|---|---|---|---|
| `TenantId` | Yes | — | Your Entra ID tenant ID |
| `ClientId` | Yes | — | Your registered app's client ID |
| `PrivilegedRole` | No | `"Administrator"` | Keyword used to match role names when identifying privileged roles |
| `OutPath` | No | `.\EntraAuditReport.html` | File path for the generated HTML report |

## Sample Output

The script produces a browser-viewable HTML report with three sections: Privileged Roles, Risky Password Policies, and Password Never Expires and each showing either the flagged accounts or a clear "none found" confirmation.
