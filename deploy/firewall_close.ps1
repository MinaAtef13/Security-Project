#Requires -RunAsAdministrator
<#
  Remove the SecureVoice lab firewall rules added by firewall_open.ps1:
      powershell -ExecutionPolicy Bypass -File deploy\firewall_close.ps1
#>
$rules = Get-NetFirewallRule -Group "SecureVoice lab" -ErrorAction SilentlyContinue
if ($rules) {
    $rules | Remove-NetFirewallRule
    Write-Output "Removed $(@($rules).Count) SecureVoice lab rule(s)."
} else {
    Write-Output "No SecureVoice lab rules found."
}
