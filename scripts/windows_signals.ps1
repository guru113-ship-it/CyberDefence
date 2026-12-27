# Read only selected event IDs. Do not export account names, command lines or paths.
$ErrorActionPreference = 'Stop'
function Read-AxiomChannel([string]$Channel, [int]$EventNumber) {
    try {
        $log = Get-WinEvent -ListLog $Channel
        if (-not $log.IsEnabled) { return @{status='disabled'; events=@()} }
        $query = "*[System[(EventID=$EventNumber) and TimeCreated[timediff(@SystemTime) <= 150000]]]"
        $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new(
            [System.Diagnostics.Eventing.Reader.EventLogQuery]::new(
                $Channel, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $query))
        $items = @()
        try {
            while ($null -ne ($entry = $reader.ReadEvent())) {
                try {
                    if ($items.Count -ge 1000) { return @{status='truncated'; events=$items} }
                    $peer = ''
                    if ($EventNumber -eq 4625) {
                        $xml = [xml]$entry.ToXml()
                        $peer = ($xml.Event.EventData.Data | Where-Object Name -eq 'IpAddress').'#text'
                    }
                    $items += @{id=$entry.RecordId; time=([DateTimeOffset]$entry.TimeCreated).ToUnixTimeMilliseconds(); peer=$peer}
                } finally { $entry.Dispose() }
            }
        } finally { $reader.Dispose() }
        return @{status='reading'; events=$items}
    } catch { return @{status='unavailable'; events=@()} }
}
$dns = Read-AxiomChannel 'Microsoft-Windows-DNS-Client/Operational' 3008
@{
    dns = @{status=$dns.status; count=$dns.events.Count}
    defender = Read-AxiomChannel 'Microsoft-Windows-Windows Defender/Operational' 1116
    logons = Read-AxiomChannel 'Security' 4625
} | ConvertTo-Json -Compress -Depth 5
