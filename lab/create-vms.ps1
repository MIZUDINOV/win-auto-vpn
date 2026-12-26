# Creates the two lab virtual machines in the lab folder, by default the one
# this script lies in. Run as administrator.
# Adds a private virtual switch, which has no adapter on this computer.
param(
    [Parameter(Mandatory)][string]$WindowsIso,
    [string]$Lab = $PSScriptRoot
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $WindowsIso)) { throw "No such file: $WindowsIso" }
foreach ($n in 'VpnLab-Windows', 'VpnLab-Server') {
    if (Get-VM -Name $n -ErrorAction SilentlyContinue) { throw "$n already exists" }
}
if (-not (Get-VMSwitch -Name 'VpnLab' -ErrorAction SilentlyContinue)) {
    New-VMSwitch -Name 'VpnLab' -SwitchType Private | Out-Null
}

$s = New-VM -Name 'VpnLab-Server' -Generation 2 -MemoryStartupBytes 1GB -NoVHD -SwitchName 'VpnLab' -Path "$Lab\vm"
Set-VM $s -ProcessorCount 1 -StaticMemory -AutomaticCheckpointsEnabled $false
Add-VMDvdDrive $s -Path (Get-Item "$Lab\linux\alpine-virt-*.iso").FullName
Add-VMDvdDrive $s -Path "$Lab\linux\lab-server.iso"
$boot = Get-VMDvdDrive $s | Where-Object Path -like '*alpine-virt*'
Set-VMFirmware $s -EnableSecureBoot Off -FirstBootDevice $boot

# Windows Setup needs the internet, so it starts on the default switch.
$w = New-VM -Name 'VpnLab-Windows' -Generation 2 -MemoryStartupBytes 8GB `
    -NewVHDPath "$Lab\vm\VpnLab-Windows.vhdx" -NewVHDSizeBytes 64GB -SwitchName 'Default Switch' -Path "$Lab\vm"
Set-VM $w -ProcessorCount 4 -StaticMemory -AutomaticCheckpointsEnabled $false
Add-VMDvdDrive $w -Path $WindowsIso
Set-VMFirmware $w -FirstBootDevice (Get-VMDvdDrive $w)
Set-VMKeyProtector $w -NewLocalKeyProtector
Enable-VMTPM $w
Get-VM VpnLab-* | Format-Table Name, State, Generation
