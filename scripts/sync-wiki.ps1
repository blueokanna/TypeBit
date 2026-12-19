# Sync the in-repo docs/wiki/ directory to the GitHub Wiki.
#
# The GitHub Wiki is a separate git repository (<owner>/<repo>.wiki.git),
# so it must be pushed to explicitly. This script clones it, mirrors
# docs/wiki/ into it, and pushes.
#
# Requirements:
#   - Python 3
#   - GitHub CLI (`gh`) installed and authenticated: `gh auth login`
#     (or set GH_TOKEN / GITHUB_TOKEN in the environment)
#
# Usage:
#   powershell -File scripts/sync-wiki.ps1
#   or simply:  .\scripts\sync-wiki.ps1
#
# Optional: pass the target as an argument, e.g.
#   .\scripts\sync-wiki.ps1 blueokanna/TypeBit

$ErrorActionPreference = "Stop"

# Resolve the owner/repo from the first `git remote` if not given.
$Target = $args[0]
if (-not $Target) {
    $remote = git remote get-url origin 2>$null
    if ($remote -match "github.com[:/]([^/]+)/([^/.]+)(\.git)?$") {
        $Target = "$($matches[1])/$($matches[2])"
    }
}
if (-not $Target) {
    Write-Error "Could not determine the GitHub repo. Pass it explicitly: sync-wiki.ps1 <owner>/<repo>"
}

# gh CLI is required for authenticated access to the wiki repository.
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    Write-Error "GitHub CLI 'gh' is required. Install it from https://cli.github.com and run: gh auth login"
}

$tmp = Join-Path $env:TEMP ([System.IO.Path]::GetRandomFileName())
try {
    gh repo clone "$Target.wiki" $tmp -- --quiet
    if ($LASTEXITCODE) { throw "Wiki clone failed" }
    git -C $tmp rm -r --quiet --ignore-unmatch '*.md'
    if ($LASTEXITCODE) { throw "Could not remove old wiki pages" }
    python (Join-Path $PSScriptRoot 'render-wiki.py') $Target $tmp
    if ($LASTEXITCODE) { throw "Wiki rendering failed" }
    git -C $tmp add -A
    if ($LASTEXITCODE) { throw "Could not stage wiki pages" }
    git -C $tmp diff --cached --quiet
    if ($LASTEXITCODE -eq 0) {
        Write-Host "No wiki changes."
        return
    }
    if ($LASTEXITCODE -ne 1) { throw "Wiki comparison failed" }
    git -C $tmp commit -m "sync wiki from docs/wiki"
    if ($LASTEXITCODE) { throw "Wiki commit failed" }
    git -C $tmp push
    if ($LASTEXITCODE) { throw "Wiki push failed" }
    Write-Host "Wiki synced: https://github.com/$Target/wiki"
} finally {
    if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
}
