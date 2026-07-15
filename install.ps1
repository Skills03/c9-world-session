$ErrorActionPreference = "Stop"

$Repo = Split-Path -Parent $MyInvocation.MyCommand.Path
$Parent = Split-Path -Parent $Repo
$Dependencies = @{
    "c9-min" = "https://github.com/Skills03/c9-min.git"
    "c9-world-elegant" = "https://github.com/Skills03/c9-world-elegant.git"
}

foreach ($Name in $Dependencies.Keys) {
    $Path = Join-Path $Parent $Name
    if (-not (Test-Path $Path)) {
        git clone $Dependencies[$Name] $Path
    }
}

cargo build --release --manifest-path (Join-Path $Repo "Cargo.toml")
$Bin = Join-Path $HOME ".cargo\bin"
New-Item -ItemType Directory -Force $Bin | Out-Null
Copy-Item (Join-Path $Repo "target\release\c9-world-session.exe") (Join-Path $Bin "c9-world.exe") -Force

Write-Host "Installed $Bin\c9-world.exe"
Write-Host "Run: c9-world help"
