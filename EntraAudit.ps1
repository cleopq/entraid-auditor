#Prompt user for mandatory IDs input to connect to MgGraph. 
[CmdletBinding()]
param (
        [Parameter(Mandatory=$true, HelpMessage="Enter your tenant ID.")] 
        [string]$TenantId,

        [Parameter(Mandatory=$true, HelpMessage="Enter your client ID.")]
        [string]$ClientId,

        [string[]]$scopes = @("User.ReadWrite.All", "Directory.Read.All"),  

        [string]$PrivilegedRole = 'Administrator',

        [string]$OutPath = ".\EntraAuditReport.html"
    )

    #Establish connection to Mg Graph
    Connect-MgGraph -TenantId $tenantId -ClientId $clientId -Scopes $scopes  

    
    #User with privileged access
    Write-Host "=== Privileged roles check ==="
    $AllAdminRoles = Get-MgDirectoryRole -All               #Get all administrator roles assigned to user. 

    Write-Host "Found $(($AllAdminRoles).Count) active administrative roles." -ForegroundColor DarkMagenta 
   
    $AllAdminRoles | Select-Object Id, DisplayName, Description | Format-Table -AutoSize        

    $PrivilegedMembers = @{}
    foreach ($user in $AllAdminRoles) {
        if ($user.DisplayName -match $PrivilegedRole) {
            $Members = Get-MgDirectoryRoleMember -DirectoryRoleId $user.Id              #Map roles to respective users with their Id.
        
           foreach ($Member in $Members) {
                if ( -not $PrivilegedMembers.ContainsKey($Member.Id)) {                
                    $PrivilegedMembers[$Member.Id] = [PSCustomObject]@{            #Create a custom object per memberId if record hasn't found yet
                        MemberId = $Member.Id
                        Roles = @()
                        Description = $user.Description
                    }                    
                } 
                $PrivilegedMembers[$Member.Id].Roles += $user.DisplayName            #Append the role to the existing member's Roles list
            }           
        }   
    }

    $PrivilegedSummary = $PrivilegedMembers.Values | ForEach-Object {
        [PSCustomObject]@{
            MemberId   = $_.MemberId
            Roles      = $_.Roles -join ", "                                    #Convert the Roles list into a comma-separated string.
            Description = $_.Description
        }
    }     

    
    
    #Check if password policies are at risk
    Write-Host "=== Risky password policies check ===" 
    $PasswordAtRiskUsers = Get-MgUser -All -Property DisplayName, UserPrincipalName, Department, PasswordPolicies | Where-Object {
        $Policies = $_.PasswordPolicies -split ",\s*" 
        ( $Policies -contains "DisablePasswordExpiration" ) -or 
        ( $Policies -contains "DisableStrongPassword" )
    }

    if (-not $PasswordAtRiskUsers) {
        Write-Host "There is no user with password policies at risk. $([char]0x2713)" -ForegroundColor Green
    } else {
        Write-Host "$([char]0x26A0) Users account with policies at risk: " -BackgroundColor DarkCyan
        $PasswordAtRiskUsers | Select-Object DisplayName, UserPrincipalName, Department | Format-Table -AutoSize
        Write-Warning "$([char]0x26A0) Required password policy review." -WarningAction Continue
    }

    #Check if any user with password never expire enabled
    $PasswordNeverExpireUsers = Get-MgUser -All -Property UserPrincipalName, Id, PasswordPolicies | Select-Object Id, UserPrincipalName, @{N="PasswordNeverExpires";E={($_.PasswordPolicies -split ",\s*") -contains "DisablePasswordExpiration"}} | Where-Object {$_.PasswordNeverExpires}
    
    Write-Host "`n=== Password never expire check === " -NoNewLine 

    if (-not $PasswordNeverExpireUsers) {
        Write-Host "`nNo user with password never expire found. $([char]0x2713)`n" -ForegroundColor Green
    } else {
        Write-Host "`n $([char]0x26A0) Found user(s) with 'Password Never Expire' enabled: " -ForegroundColor Red
        $PasswordNeverExpireUsers | Select-Object UserPrincipalName, Id | Format-Table

        Write-Warning "$([char]0x26A0) Required password policy review or set all as expirable." -WarningAction Continue

        $AdminConsent = Read-Host "Auto-update all to expirable? (Y/N)"        #Prompt admin to confirm whether want to update the policy
        if ($AdminConsent -eq 'Y') {
            foreach ($user in $PasswordNeverExpireUsers) { 
                Update-MgUser -UserId $user.Id -PasswordPolicies None          #Disable the password never expire policy
                Write-Host "Updated for: $($user.UserPrincipalName)`n" 
            }
            } else {
                Write-Host "No positive confirmation. Skipped updates.`n" -ForegroundColor DarkBlue
            }
        }

#Convert results to HTML
$Style = @"
<style>
    body { font-family: Segoe UI, sans-serif; margin: 40px; background-color: #f4f4f4; }
    h1 { color: #2c3e50; }
    h2 { color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 5px; }
    table { border-collapse: collapse; width: 100%; margin-bottom: 25px; background: white; }
    th, td { border: 1px solid #ddd; padding: 8px 12px; text-align: left; }
    th { background-color: #3498db; color: white; }
</style>
"@

    $Check1 = $PrivilegedSummary | ConvertTo-Html -Fragment -PreContent "<h2>Privileged Roles Check:</h2><p>Found $(($AllAdminRoles).Count) active administrative roles.</P>"

    $Check2 = if ( $null -eq $PasswordAtRiskUsers -or $PasswordAtRiskUsers.Count -eq 0 ) {
            "<h2>Risky Password Policies:</h2><p>No risky policies found. Monitor consistently.</p>"
            } else {
            $PasswordAtRiskUsers | Select-Object DisplayName, UserPrincipalName, Department, PasswordPolicies | ConvertTo-Html -Fragment -PreContent "<h2>Risky Password Policies:</h2>"
            }
                   
    $Check3 = if ( @($PasswordNeverExpireUsers).Count -eq 0 ) {
            "<h2>Password Never Expire Check:</h2><p>No user with password never expire found.</p>" 
            } else { 
            $PasswordNeverExpireUsers | ConvertTo-Html -Fragment -PreContent "<h2>Password Never Expire Check:</h2><p>Found user(s) with 'Password Never Expire' enabled:</p>"
            }
        
    ConvertTo-Html -Title "Entra ID Security Audit Report" -Head $Style -Body ($Check1 + $Check2 + $Check3) -PostContent "<p>End of report.</p>" | Out-File -FilePath $OutPath -Encoding utf8

    Invoke-Item $OutPath