# Собирает, подписывает и по желанию публикует релиз.
#
# Проект лежит в папке «Исходники», готовая программа в соседней папке «FerrumFlash».
#
#   .\tools\release.ps1            сборка, подпись и замена программы в папке «FerrumFlash»
#   .\tools\release.ps1 -Publish   то же самое и релиз на GitHub
#
# Перед выпуском: поднять version в Cargo.toml, описать изменения в docs\release-notes.md, сделать коммит.

param(
    [switch]$Publish,
    [string]$Key = "$env:USERPROFILE\.ferrumflash\update.key",
    [string]$Out = (Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'FerrumFlash')
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
Set-Location -LiteralPath $root

# Папка результата очищается, поэтому в ней не может лежать сам проект, а она сама не может
# лежать внутри него. Так было бы, если скачать репозиторий в папку с именем FerrumFlash.
$Out = [IO.Path]::GetFullPath($Out).TrimEnd('\')
$ignoreCase = [StringComparison]::OrdinalIgnoreCase
if ("$root\".StartsWith("$Out\", $ignoreCase) -or "$Out\".StartsWith("$root\", $ignoreCase)) {
    throw "Папка результата $Out пересекается с исходниками. Укажите другую: -Out <папка>"
}

function Invoke-Checked([string]$What, [scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "${What}: ошибка $LASTEXITCODE." }
}

if ($Publish -and (git status --porcelain)) { throw 'Сначала сделайте коммит: релиз должен точно соответствовать исходникам.' }

$meta = cargo metadata --no-deps --format-version 1 | ConvertFrom-Json
$version = ($meta.packages | Where-Object name -eq 'ferrumflash').version
$exe = Join-Path $meta.target_directory 'release\FerrumFlash.exe'
$dist = Join-Path $meta.target_directory 'ferrumflash-dist'

# Сначала создаётся папка результата, потом идёт сборка. Содержимое меняется только после её успеха.
New-Item -ItemType Directory -Force $Out | Out-Null

# Запущенный exe заменить нельзя. Лучше узнать об этом до сборки, а не после неё.
$running = Get-Process FerrumFlash -ErrorAction SilentlyContinue | Where-Object Path -eq "$Out\FerrumFlash.exe"
if ($running) { throw 'FerrumFlash запущен. Закройте его: значок в области уведомлений, затем «Выйти».' }

Invoke-Checked 'Тесты' { cargo test --workspace --exclude ferrumflash --quiet }
Invoke-Checked 'Сборка' { cargo build --release -p ferrumflash -p ff-release }

New-Item -ItemType Directory -Force $dist | Out-Null
Copy-Item $exe $dist -Force
$signer = Join-Path $meta.target_directory 'release\ff-release.exe'
Invoke-Checked 'Подпись' { & $signer sign $Key "$dist\FerrumFlash.exe" $version 'docs\release-notes.md' $dist }

# Tauri при сборке создаёт служебные схемы. Среди исходников они не нужны.
if (Test-Path 'app\gen') { Remove-Item 'app\gen' -Recurse -Force }

Get-ChildItem -LiteralPath $Out -Force | Remove-Item -Recurse -Force
Copy-Item "$dist\FerrumFlash.exe" $Out
"Готово: $Out\FerrumFlash.exe, версия $version"

if ($Publish) {
    Invoke-Checked 'Отправка кода' { git push origin HEAD }
    $commit = git rev-parse HEAD
    Invoke-Checked 'Релиз' {
        gh release create "v$version" "$dist\FerrumFlash.exe" "$dist\latest.json" "$dist\latest.json.sig" --target $commit --title "FerrumFlash $version" --notes-file 'docs\release-notes.md'
    }
}
