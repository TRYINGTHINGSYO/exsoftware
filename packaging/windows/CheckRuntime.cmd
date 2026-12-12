@echo off
setlocal
set "system=%SystemRoot%\System32"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "system=%SystemRoot%\Sysnative"
"%system%\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -Command ^
    "$ErrorActionPreference = 'Stop';" ^
    "try {" ^
    "    foreach ($name in 'vcruntime140.dll', 'vcruntime140_1.dll') {" ^
    "        $path = Join-Path ([Environment]::SystemDirectory) $name;" ^
    "        $file = Get-Item -LiteralPath $path;" ^
    "        $v = $file.VersionInfo;" ^
    "        $version = [version]::new($v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart);" ^
    "        if ($version -lt [version]'14.51.36247.0') { throw ('{0} is version {1}.' -f $name, $version) }" ^
    "        $reader = [IO.BinaryReader]::new($file.OpenRead());" ^
    "        try {" ^
    "            $reader.BaseStream.Position = 60;" ^
    "            $reader.BaseStream.Position = $reader.ReadInt32();" ^
    "            if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) { throw ($name + ' is not an x64 DLL.') }" ^
    "        } finally { $reader.Dispose() }" ^
    "    }" ^
    "} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }" ^
    "exit 0"
if "%errorlevel%"=="0" exit /b 0
>&2 echo ExSoftware requires Microsoft Visual C++ Redistributable ^(x64^) 14.51.36247.0 or newer.
>&2 echo Install or repair it with Microsoft's official installer, then try again.
>&2 echo https://aka.ms/vc14/vc_redist.x64.exe
exit /b 1
