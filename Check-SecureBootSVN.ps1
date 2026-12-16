# Check-SecureBootSVN.ps1
# Tells whether a boot manager SVN entry is present in the Secure Boot dbx that the firmware
# measured at the last boot, using only the measured boot log cached in the registry
# (HKLM\SYSTEM\CurrentControlSet\Control\IntegrityServices\WBCL). No admin rights needed.
#
# Exit codes: 0 = SVN present, 1 = SVN absent, 2 = cannot tell

$EV_EFI_VARIABLE_DRIVER_CONFIG = [uint32]2147483649   # 0x80000001
$SHA256_TYPE = [guid]'c1c41626-504c-4092-aca9-41f936934328'   # EFI_CERT_SHA256_GUID

function Get-Guid([byte[]]$b, [int]$o) {
    $g = New-Object byte[] 16
    [Array]::Copy($b, $o, $g, 0, 16)
    return [guid]::new($g)
}

# --- 1. Read the measured boot log --------------------------------------------------------
try {
    $log = [byte[]](Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\IntegrityServices' -Name WBCL -ErrorAction Stop).WBCL
} catch {
    Write-Output "UNKNOWN: cannot read IntegrityServices\WBCL ($($_.Exception.Message))"
    exit 2
}
Write-Output ("Measured boot log: {0} bytes" -f $log.Length)

# --- 2. Parse the TCG event log -----------------------------------------------------------
# First event is in the old SHA1 format and must be the "Spec ID Event03" header,
# which lists the hash algorithms (and their sizes) used by every following event.
$o = 0
$firstSize = [BitConverter]::ToUInt32($log, 28)
$spec = [Text.Encoding]::ASCII.GetString($log, 32, 15)
if ($spec -ne 'Spec ID Event03') {
    Write-Output "UNKNOWN: not a TCG2 crypto-agile log (header: '$spec')"
    exit 2
}
$algSizes = @{}
$nAlgs = [BitConverter]::ToUInt32($log, 32 + 24)
for ($i = 0; $i -lt $nAlgs; $i++) {
    $p = 32 + 28 + 4 * $i
    $algSizes[[int][BitConverter]::ToUInt16($log, $p)] = [int][BitConverter]::ToUInt16($log, $p + 2)
}
$o = 32 + $firstSize

# Walk TCG_PCR_EVENT2 records: PCR, type, digest count, (algId, digest)*, event size, event.
# Keep the last EFI variable measurement of "dbx" (PCR 7).
$dbxStart = -1; $dbxLen = 0; $secureBoot = $null
try {
    while ($o + 12 -le $log.Length) {
        $pcr   = [BitConverter]::ToUInt32($log, $o)
        $etype = [BitConverter]::ToUInt32($log, $o + 4)
        $cnt   = [BitConverter]::ToUInt32($log, $o + 8)
        $p = $o + 12
        for ($i = 0; $i -lt $cnt; $i++) {
            $alg = [int][BitConverter]::ToUInt16($log, $p)
            if (-not $algSizes.ContainsKey($alg)) { throw "unknown digest algorithm 0x$('{0:x}' -f $alg)" }
            $p += 2 + $algSizes[$alg]
        }
        $esize = [BitConverter]::ToUInt32($log, $p)
        $ev = $p + 4
        if ($ev + $esize -gt $log.Length) { break }

        if ($pcr -eq 7 -and $etype -eq $EV_EFI_VARIABLE_DRIVER_CONFIG) {
            # UEFI_VARIABLE_DATA: VendorGuid(16) NameLength(u64, chars) DataLength(u64) Name(UTF-16) Data
            $nameLen = [int][BitConverter]::ToUInt64($log, $ev + 16)
            $dataLen = [int][BitConverter]::ToUInt64($log, $ev + 24)
            $name = [Text.Encoding]::Unicode.GetString($log, $ev + 32, 2 * $nameLen)
            $dataStart = $ev + 32 + 2 * $nameLen
            if ($name -ceq 'dbx') { $dbxStart = $dataStart; $dbxLen = $dataLen }
            if ($name -ceq 'SecureBoot' -and $dataLen -ge 1) { $secureBoot = $log[$dataStart] }
        }
        $o = $ev + $esize
    }
} catch {
    Write-Output "UNKNOWN: could not parse the log ($($_.Exception.Message))"
    exit 2
}

if ($null -ne $secureBoot) {
    Write-Output ("Secure Boot at last boot: {0}" -f $(if ($secureBoot -eq 1) { 'enabled' } else { 'disabled' }))
}
if ($dbxStart -lt 0) {
    Write-Output "UNKNOWN: no dbx measurement found in the log"
    exit 2
}

# --- 3. Walk the dbx EFI_SIGNATURE_LISTs and look for SVN-style entries --------------------
# EFI_SIGNATURE_LIST: SignatureType(16) ListSize(u32) HeaderSize(u32) SignatureSize(u32) Header Entries
# Each entry: SignatureOwner(16) + data. For EFI_CERT_SHA256 the data is 32 bytes.
$entries = 0; $found = @()
$o = $dbxStart; $end = $dbxStart + $dbxLen
while ($o + 28 -le $end) {
    $stype = Get-Guid $log $o
    $lsize = [int][BitConverter]::ToUInt32($log, $o + 16)
    $hsize = [int][BitConverter]::ToUInt32($log, $o + 20)
    $ssize = [int][BitConverter]::ToUInt32($log, $o + 24)
    if ($lsize -lt 28 -or $ssize -lt 16 -or $o + $lsize -gt $end) { break }
    $e = $o + 28 + $hsize
    while ($e + $ssize -le $o + $lsize) {
        $entries++
        if ($stype -eq $SHA256_TYPE -and $ssize -eq 48) {
            # A real SHA-256 is random: 10+ zero bytes in its last 16 bytes basically never happens.
            # An SVN entry is an identifier GUID + a small version number + zero padding.
            $zeros = 0
            for ($k = $e + 32; $k -lt $e + 48; $k++) { if ($log[$k] -eq 0) { $zeros++ } }
            if ($zeros -ge 10) {
                $tail = ($log[($e + 32)..($e + 47)] | ForEach-Object { $_.ToString('x2') }) -join ''
                $found += [pscustomobject]@{
                    Owner = Get-Guid $log $e
                    Id    = Get-Guid $log ($e + 16)
                    Tail  = $tail
                }
            }
        }
        $e += $ssize
    }
    $o += $lsize
}

Write-Output ("Measured dbx: {0} bytes, {1} entries" -f $dbxLen, $entries)
foreach ($f in $found) {
    Write-Output ("  SVN entry: id={0} owner={1} data={2}" -f $f.Id, $f.Owner, $f.Tail)
}
if ($found.Count -gt 0) {
    Write-Output "RESULT: SVN PRESENT in the dbx measured at last boot"
    exit 0
}
Write-Output "RESULT: no SVN in the dbx measured at last boot"
exit 1
