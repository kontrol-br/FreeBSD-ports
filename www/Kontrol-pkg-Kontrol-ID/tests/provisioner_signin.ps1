# Windows PowerShell 5.1, standard user. Tests the shipped assembly in a volatile
# HKCU test key. No changes to Winlogon, local accounts, certificates or WinRM.
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot '..\files\usr\local\www\kontrol-id\Kontrol-ID-Provisioner.exe'
$version, $sha = ([IO.File]::ReadAllText("$exe.version")).Trim().Split(' ')
if ((Get-FileHash -LiteralPath $exe).Hash -ne $sha -or
    [Diagnostics.FileVersionInfo]::GetVersionInfo($exe).FileVersion -ne $version) {
    throw 'Version or hash mismatch'
}
$assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($exe))
$type = $assembly.GetType('Kontrol.Identity.Provisioner.StationAccount', $true)
$name = $type.GetField('Name', 'Static,NonPublic').GetRawConstantValue()
$description = $type.GetField('Description', 'Static,NonPublic').GetRawConstantValue()
$flags = [Reflection.BindingFlags]'Static,NonPublic'
$tile = $type.GetMethod('SetTile',$flags)
$owner = $type.GetMethod('VerifyOwner',$flags)
function Check($ok, $label) {
    if (!$ok) { throw $label }
    Write-Output "PASS $label"
}
function Refused($action, $label) {
    $rejected = $false
    try { & $action } catch { $rejected = $_.Exception.GetBaseException() -is [InvalidOperationException] }
    Check $rejected $label
}
$keyPath = 'Software\Kontrol-ID-Test-' + [guid]::NewGuid().ToString('N')
$root = [Microsoft.Win32.Registry]::CurrentUser
$test = $root.CreateSubKey($keyPath, 'ReadWriteSubTree', 'Volatile')
try {
    $state = $test.CreateSubKey('Enrollment','ReadWriteSubTree','Volatile')
    $list = $test.CreateSubKey('TestTiles','ReadWriteSubTree','Volatile')
    $list.SetValue('OtherUser', 1)
    foreach ($original in @($null, 0, 1, -1)) {
        $list.DeleteValue($name, $false)
        $state.DeleteValue('PreviousSignInTile', $false)
        if ($null -ne $original) { $list.SetValue($name, $original) }
        $tile.Invoke($null, @($state, $list, $false))
        $tile.Invoke($null, @($state, $list, $false))
        Check ($list.GetValue($name) -eq 0 -and $list.GetValueKind($name) -eq 'DWord') "hide twice ($original)"
        $tile.Invoke($null, @($state, $list, $true))
        Check ($original -eq $list.GetValue($name)) "restore ($original)"
    }
    $list.DeleteValue($name)
    $state.DeleteValue('PreviousSignInTile')
    $tile.Invoke($null, @($state, $list, $false))
    $list.SetValue($name, 1)
    $tile.Invoke($null, @($state, $list, $true))
    Check ($list.GetValue($name) -eq 1) 'preserve later admin change'
    Check ($list.GetValue('OtherUser') -eq 1) 'preserve other account'
    $list.SetValue($name, 'unexpected')
    Refused { $tile.Invoke($null, @($state, $list, $false)) } 'reject unexpected registry type'
    $sid = 'S-1-5-21-10-20-30-1001'
    Refused { $owner.Invoke($null, @($null, $sid, $description)) } 'refuse unmanaged account'
    $state.SetValue('LocalAccount', $name)
    $state.SetValue('ServerCertificateThumbprint', 'test-server')
    $state.SetValue('IssuerThumbprint', 'test-issuer')
    Refused { $owner.Invoke($null, @($state, $sid, 'foreign')) } 'refuse legacy account without marker'
    $owner.Invoke($null, @($state, $sid, $description))
    Check $true 'recognize previous enrollment'
    $state.SetValue('LocalAccountSid', $sid)
    $owner.Invoke($null, @($state, $sid, $description))
    Refused { $owner.Invoke($null, @($state, ($sid + '1'), $description)) } 'refuse replaced SID'
    $native = $assembly.GetType('Kontrol.Identity.Provisioner.NativeMethods', $true)
    $groups = $native.GetMethod('WinRmGroupSids', $flags).Invoke($null, @())
    Check (($groups -join ',') -eq 'S-1-5-32-545,S-1-5-32-580') 'only Users and Remote Management Users for WinRM'
    $form = $assembly.GetType('Kontrol.Identity.Provisioner.ProvisionerForm')
    $setup = $form.GetMethod('BuildWinRmScript',$flags).Invoke($null, @(
        'test-host','thumb','*','issuer','','*',$name,'dummy',5986,[string[]]@('192.0.2.1')))
    [void][scriptblock]::Create($setup)
    Check ($setup -notmatch '(Restart|Stop)-Service') 'configure the listener without stopping WinRM or WMI'
    foreach ($cleanupSid in @($null, $sid)) {
        $scriptText = $form.GetMethod('BuildRemovalScript',$flags).Invoke($null, @('cert','subject','resource','issuer',$cleanupSid))
        [void][scriptblock]::Create($scriptText)
    }
    Check $true 'removal scripts parse with and without account'
    Write-Output "OK Provisioner $version"
} finally {
    if ($list) { $list.Dispose() }
    if ($state) { $state.Dispose() }
    $test.Dispose()
    $root.DeleteSubKeyTree($keyPath, $false)
}
