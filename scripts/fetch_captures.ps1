# Optional re-download of the labeled CSV metadata only.
$ErrorActionPreference = 'Stop'
$manifest = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'ctu-sources.json') | ConvertFrom-Json
$folder = Join-Path $PSScriptRoot '../.demo'
New-Item -ItemType Directory -Force -Path $folder | Out-Null
foreach ($capture in $manifest.PSObject.Properties) {
    $id = $capture.Name
    $url = $capture.Value.url
    if ($id -notmatch '^[0-9]+$' -or $url -notmatch '^https://mcfp\.felk\.cvut\.cz/publicDatasets/CTU-Malware-Capture-Botnet-[0-9]+/detailed-bidirectional-flow-labels/capture[0-9-]+\.binetflow$') {
        throw 'Unexpected capture address'
    }
    $target = Join-Path $folder "ctu$id.binetflow"
    if (Test-Path -LiteralPath $target) {
        if ((Get-FileHash -LiteralPath $target).Hash -ne $capture.Value.sha256) {
            throw "Local capture $id differs. Existing file preserved."
        }
        continue
    }
    curl.exe -fsS --max-time 1200 -o "$target.part" $url
    if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath "$target.part").Hash -ne $capture.Value.sha256) {
        throw "Could not verify capture $id"
    }
    Move-Item -LiteralPath "$target.part" -Destination $target
}
