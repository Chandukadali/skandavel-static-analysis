# Benign system volume check script
Get-Volume | Where-Object { $_.DriveLetter } | Select-Object DriveLetter, SizeRemaining | Format-Table
Write-Output 'Disk inventory completed successfully.'
