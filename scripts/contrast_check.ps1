$css = Get-Content -Raw (Join-Path $PSScriptRoot '..\assets\css\style.css')

function Parse-Vars($block) {
    $h = @{}
    [regex]::Matches($block, '(--[a-z0-9-]+)\s*:\s*([^;]+);') | ForEach-Object {
        $v = ($_.Groups[2].Value -replace '/\*.*?\*/', '').Trim()
        $h[$_.Groups[1].Value] = $v
    }
    return $h
}

$lightBlock = [regex]::Match($css, ':root,\s*:root\[data-theme="light"\]\s*\{([\s\S]*?)\r?\n\}').Groups[1].Value
$darkBlock  = [regex]::Match($css, ':root\[data-theme="dark"\],\s*\[data-theme="dark"\]\s*\{([\s\S]*?)\r?\n\}').Groups[1].Value
$themes = @{ light = (Parse-Vars $lightBlock); dark = (Parse-Vars $darkBlock) }

function Resolve-Val($vars, $v) {
    for ($i = 0; $i -lt 5; $i++) {
        if ($v -match '^var\((--[a-z0-9-]+)\)$' -and $vars.ContainsKey($Matches[1])) {
            $v = $vars[$Matches[1]]
        } else { break }
    }
    return $v
}

function Parse-Col($s) {
    if ($s -match '^#([0-9a-fA-F]{6})$') {
        $x = $Matches[1]
        return @{ r = [Convert]::ToInt32($x.Substring(0,2),16); g = [Convert]::ToInt32($x.Substring(2,2),16); b = [Convert]::ToInt32($x.Substring(4,2),16); a = 1.0 }
    }
    if ($s -match 'rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)') {
        $a = if ($Matches[4]) { [double]$Matches[4] } else { 1.0 }
        return @{ r = [double]$Matches[1]; g = [double]$Matches[2]; b = [double]$Matches[3]; a = $a }
    }
    return $null
}

function Lum($c) {
    $arr = @($c.r, $c.g, $c.b) | ForEach-Object {
        $s = $_ / 255.0
        if ($s -le 0.03928) { $s / 12.92 } else { [Math]::Pow(($s + 0.055)/1.055, 2.4) }
    }
    return 0.2126 * $arr[0] + 0.7152 * $arr[1] + 0.0722 * $arr[2]
}

$fails = 0
foreach ($tn in @('light', 'dark')) {
    $v = $themes[$tn]
    $base = Parse-Col (Resolve-Val $v $v['--bg-surface'])
    $pairs = @(
        @('text-primary / bg-surface', '--text-primary', '--bg-surface'),
        @('text-muted / bg-surface', '--text-muted', '--bg-surface'),
        @('text-muted / bg-canvas', '--text-muted', '--bg-canvas'),
        @('row-hover', '--text-primary', '--row-hover-bg'),
        @('row-zebra', '--text-primary', '--row-zebra-bg'),
        @('row-selected', '--text-primary', '--row-selected-bg'),
        @('row-info', '--on-info', '--row-info-bg'),
        @('row-warning', '--on-warning', '--row-warning-bg'),
        @('row-critical/tampered', '--on-critical', '--row-critical-bg'),
        @('row-locked', '--on-locked', '--row-locked-bg'),
        @('alert-error', '--on-danger', '--danger-bg'),
        @('alert-success', '--on-success', '--success-bg'),
        @('alert-warning', '--on-warning', '--warning-bg'),
        @('badge-dept', '--badge-dept-text', '--badge-dept-bg'),
        @('badge-role', '--badge-role-text', '--badge-role-bg'),
        @('btn-danger', '#ffffff', '--btn-danger-bg'),
        @('btn-success', '#ffffff', '--btn-success-bg'),
        @('btn-warning', '#ffffff', '--btn-warning-bg')
    )
    Write-Output "=== $tn ==="
    foreach ($p in $pairs) {
        $fgS = if ($p[1].StartsWith('#')) { $p[1] } else { $v[$p[1]] }
        $fg = Parse-Col (Resolve-Val $v $fgS)
        $bg = Parse-Col (Resolve-Val $v $v[$p[2]])
        if ($bg.a -lt 1.0) {
            $bg = @{ r = ($bg.r * $bg.a + $base.r * (1 - $bg.a)); g = ($bg.g * $bg.a + $base.g * (1 - $bg.a)); b = ($bg.b * $bg.a + $base.b * (1 - $bg.a)); a = 1.0 }
        }
        $l1 = Lum $fg; $l2 = Lum $bg
        $ratio = ([Math]::Max($l1, $l2) + 0.05) / ([Math]::Min($l1, $l2) + 0.05)
        $ok = $ratio -ge 4.5
        if (-not $ok) { $fails++ }
        Write-Output ("{0,-5} {1,-26} {2:N2}:1" -f ($(if ($ok) { 'PASS' } else { 'FAIL' }), $p[0], $ratio))
    }
}
Write-Output "FAILS=$fails"
if ($fails -gt 0) { exit 1 }
