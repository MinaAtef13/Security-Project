#Requires -RunAsAdministrator
<#
  SecureVoice lab: allow inbound TCP on the lab ports for the PRIVATE network profile only.
  Run on the Destination laptop (port 50020) and on the relay laptop (port 50021):
      powershell -ExecutionPolicy Bypass -File deploy\firewall_open.ps1
      powershell -ExecutionPolicy Bypass -File deploy\firewall_open.ps1 -Ports 50020
  Remove after the lab with deploy\firewall_close.ps1.
  The Wi-Fi/hotspot connection itself must be set to "Private":
      Get-NetConnectionProfile
      Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private
#>
param([int[]]$Ports = @(50020, 50021))

$name = "SecureVoice lab TCP " + ($Ports -join ",")
Get-NetFirewallRule -Group "SecureVoice lab" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName $name -Group "SecureVoice lab" -Direction Inbound -Protocol TCP `
    -LocalPort $Ports -Profile Private -Action Allow | Out-Null
Write-Output "Added inbound rule '$name' (Private profile only)."
Get-NetConnectionProfile | Select-Object InterfaceAlias, Name, NetworkCategory | Format-Table -AutoSize
