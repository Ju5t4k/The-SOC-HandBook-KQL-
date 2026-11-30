# Parse every tracked .ps1 with the PowerShell parser and fail on any syntax error.
# Proves the scripts parse; it does not run them.
$files = & git ls-files '*.ps1'
$bad = 0
foreach ($f in $files) {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $f).Path, [ref]$tokens, [ref]$errors)
    if ($errors -and $errors.Count -gt 0) {
        foreach ($e in $errors) {
            Write-Output ("::error file={0},line={1}::{2}" -f $f, $e.Extent.StartLineNumber, $e.Message)
        }
        $bad++
    } else {
        Write-Output ("ok  {0}" -f $f)
    }
}
Write-Output ("{0} files, {1} with errors" -f @($files).Count, $bad)
exit $bad
