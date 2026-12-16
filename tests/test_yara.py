from engine.yara_layer import YaraLayer


def test_eicar_matches(cfg, eicar_file):
    r = YaraLayer(cfg.rules_dir).scan(eicar_file)
    assert r.hit
    assert "EICAR_Test_File" in r.detail
    assert r.meta["max_severity"] == "high"


def test_text_file_does_not_match(cfg, tmp_path):
    p = tmp_path / "note.txt"
    p.write_text("just a note")
    assert not YaraLayer(cfg.rules_dir).scan(p).hit


def test_rule_file_is_not_plaintext_eicar(cfg):
    assert b"EICAR-STANDARD" not in (cfg.rules_dir / "eicar.yar").read_bytes()
