#Requires -Version 7.3
param(
    [switch] $Worker,
    [string] $Python,
    [string] $Git,
    [string] $AccountSid
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

if ($Worker) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($identity.User.Value -ne $AccountSid -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'The test process did not start as the disposable standard user.'
    }
    $profilePath = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
    if ([IO.Path]::GetPathRoot($profilePath) -ne 'C:\') {
        throw 'The test user needs a local C: profile.'
    }
    $source = Join-Path $profilePath 'SafeBrowse'
    $fixtures = Join-Path $profilePath 'SafeBrowse fixtures'
    New-Item -ItemType Directory -Path $fixtures | Out-Null
    $env:TEMP = $env:TMP = $env:SAFEBROWSE_TEST_TRUSTED_ROOT = $fixtures
    $env:LOCALAPPDATA = Join-Path $profilePath 'AppData\Local'
    $env:PATH = @((Split-Path -Parent $Python), (Split-Path -Parent $Git), $PSHOME,
                  (Join-Path $env:SystemRoot 'System32')) -join ';'

    [IO.Compression.ZipFile]::ExtractToDirectory((Join-Path $PSScriptRoot 'source.zip'), $source)
    Set-Location -LiteralPath $source
    # The line-ending tests need a Git working tree. All files came from git archive HEAD.
    & $Git init --quiet
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    & $Python -I -c 'import platform, struct, sys; sys.path.insert(0, "scripts"); import windows_support as ws; assert (sys.platform, platform.python_implementation(), struct.calcsize("P")) == ("win32", "CPython", 8); assert not ws.token_elevated(); [ws.require_local_ntfs(p) for p in sys.argv[1:]]; problems = [e for p in sys.argv[1:] for e in ws.chain_exposures(p)]; assert not problems, ws.describe_exposures(problems)' $source $fixtures
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    & $Python -m unittest discover -s tests -v
    exit $LASTEXITCODE
}

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'This script requires a disposable GitHub-hosted Windows runner.'
}

$Python = (Get-Command python.exe -CommandType Application -TotalCount 1).Source
$Git = (Get-Command git.exe -CommandType Application -TotalCount 1).Source
$pwsh = Join-Path $PSHOME 'pwsh.exe'
$name = 'sbci' + [Guid]::NewGuid().ToString('N').Substring(0, 4)
$password = ConvertTo-SecureString ([Guid]::NewGuid().ToString('N') + '!Aa01') -AsPlainText -Force
$stage = Join-Path $env:ProgramData $name
$account = $null
$stageCreated = $false
try {
    $account = New-LocalUser -Name $name -Password $password
    $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    if ($account.SID -notin (Get-LocalGroupMember -SID $users).SID) {
        Add-LocalGroupMember -SID $users -Member $account
    }
    New-Item -ItemType Directory -Path $stage | Out-Null
    $stageCreated = $true
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;$($account.SID.Value))")
    Set-Acl -LiteralPath $stage -AclObject $acl

    $archive = Join-Path $stage 'source.zip'
    & $Git archive --format=zip "--output=$archive" HEAD
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    $workerScript = Join-Path $stage 'windows-offline.ps1'
    Copy-Item -LiteralPath $PSCommandPath -Destination $workerScript
    $credential = [pscredential]::new(".\$name", $password)
    # Start-Process joins ArgumentList into one Windows command line.
    $arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -Worker -Python "{1}" -Git "{2}" -AccountSid "{3}"' -f
                 $workerScript, $Python, $Git, $account.SID.Value
    $stdout = Join-Path $stage 'stdout.log'
    $stderr = Join-Path $stage 'stderr.log'
    $process = Start-Process -FilePath $pwsh -ArgumentList $arguments -Credential $credential -LoadUserProfile `
        -WorkingDirectory $stage -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru
    Get-Content -LiteralPath $stdout, $stderr -Encoding utf8
    exit $process.ExitCode
} finally {
    if ($stageCreated) { Remove-Item -LiteralPath $stage -Recurse -Force }
    if ($null -ne $account) { Remove-LocalUser -SID $account.SID }
}
