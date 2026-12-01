# Собирает, подписывает и по желанию публикует релиз.
#
#   .\tools\release.ps1            сборка, подпись, папки «FerrumFlash» и «Исходники»
#   .\tools\release.ps1 -Publish   то же самое и релиз на GitHub
#
# Перед выпуском: поднять version в Cargo.toml, описать изменения в docs\release-notes.md, сделать коммит.

param([switch]$Publish, [string]$Key = "$env:USERPROFILE\.ferrumflash\update.key")

$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)

function Invoke-Checked([string]$What, [scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "${What}: ошибка $LASTEXITCODE. Папки результата не изменены." }
}

$meta = cargo metadata --no-deps --format-version 1 | ConvertFrom-Json
$version = ($meta.packages | Where-Object name -eq 'ferrumflash').version
$exe = Join-Path $meta.target_directory 'release\FerrumFlash.exe'
$dist = Join-Path $meta.target_directory 'ferrumflash-dist'

if ($Publish -and (git status --porcelain)) { throw 'Сначала сделайте коммит: релиз должен точно соответствовать исходникам.' }

# Сначала создаются папки результата, потом идёт сборка. Содержимое меняется только после её успеха.
$app = New-Item -ItemType Directory -Force 'FerrumFlash'
$src = New-Item -ItemType Directory -Force 'Исходники'

Invoke-Checked 'Тесты' { cargo test --workspace --exclude ferrumflash --quiet }
Invoke-Checked 'Сборка' { cargo build --release -p ferrumflash -p ff-release }

New-Item -ItemType Directory -Force $dist | Out-Null
Copy-Item $exe $dist -Force
$signer = Join-Path $meta.target_directory 'release\ff-release.exe'
Invoke-Checked 'Подпись' { & $signer sign $Key "$dist\FerrumFlash.exe" $version 'docs\release-notes.md' $dist }

# В «Исходники» попадают только файлы из git, поэтому ключей и мусора сборки там нет.
$files = git -c core.quotepath=off ls-files
Get-ChildItem $app.FullName -Force | Remove-Item -Recurse -Force
Get-ChildItem $src.FullName -Force | Remove-Item -Recurse -Force
Copy-Item "$dist\FerrumFlash.exe" $app.FullName
foreach ($f in $files) {
    $to = Join-Path $src.FullName $f
    New-Item -ItemType Directory -Force (Split-Path $to) | Out-Null
    Copy-Item -LiteralPath $f $to
}
"Готово: $($app.FullName)\FerrumFlash.exe, версия $version"

if ($Publish) {
    Invoke-Checked 'Отправка кода' { git push origin HEAD }
    $commit = git rev-parse HEAD
    Invoke-Checked 'Релиз' {
        gh release create "v$version" "$dist\FerrumFlash.exe" "$dist\latest.json" "$dist\latest.json.sig" --target $commit --title "FerrumFlash $version" --notes-file 'docs\release-notes.md'
    }
}
