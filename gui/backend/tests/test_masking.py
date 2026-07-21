"""Tests for masking.py — pseudonymize client identifiers before cloud egress."""
import masking


def test_roundtrip_restores_identifiers():
    text = r"user analyst ran C:\Users\analyst\AppData\evil.exe on WIN10\analyst"
    m = masking.Masker()
    masked = m.mask(text)
    assert "analyst" not in masked
    assert "[user_" in masked
    assert m.unmask(masked) == text


def test_consistent_tokens_across_occurrences():
    m = masking.Masker()
    masked = m.mask(r"C:\Users\bob\a.txt and C:\Users\bob\b.txt and DOMAINX\bob typed it")
    # same real name -> same token everywhere
    tokens = {tok for tok in masked.split() if tok.startswith("[user_")}
    # exactly one user token value should recur
    assert masked.count("[user_1]") >= 2
    assert m.unmask(masked).count("bob") == masked.count("[user_1]")


def test_username_path_keeps_shape():
    m = masking.Masker()
    masked = m.mask(r"C:\Users\analyst\AppData\Roaming\x")
    assert masked == r"C:\Users\[user_1]\AppData\Roaming\x"


def test_wellknown_principals_pass_through():
    m = masking.Masker()
    text = r"NT AUTHORITY\SYSTEM and BUILTIN\Administrators and C:\Users\Public\run.exe"
    masked = m.mask(text)
    assert masked == text  # nothing client-identifying here
    assert m.count == 0


def test_wellknown_sid_passes_user_sid_masked():
    m = masking.Masker()
    masked = m.mask("S-1-5-18 vs S-1-5-21-111-222-333-1001")
    assert "S-1-5-18" in masked                # machine SID stays
    assert "S-1-5-21-111-222-333-1001" not in masked
    assert "[sid_1]" in masked


def test_internal_ip_masked_external_visible():
    m = masking.Masker()
    masked = m.mask("callback 8.8.8.8 from 192.168.1.5 via 10.0.0.9")
    assert "8.8.8.8" in masked                 # external/IOC stays visible
    assert "192.168.1.5" not in masked
    assert "10.0.0.9" not in masked
    assert masked.count("[ip_") == 2


def test_email_masked():
    m = masking.Masker()
    masked = m.mask("victim jdoe@client.example.com opened it")
    assert "jdoe@client.example.com" not in masked
    assert "[email_1]" in masked


def test_secret_fully_replaced_no_leak():
    m = masking.Masker()
    secret = "sk-ant-api03-ABCDEFGHIJKLMNOP1234567890"
    masked = m.mask(f"key was {secret} in history")
    assert secret not in masked
    assert "sk-ant" not in masked              # not even the redacted prefix leaks
    assert "[secret_1]" in masked
    aws = m.mask("AKIAIOSFODNN7EXAMPLE0")
    assert "AKIA" not in aws


def test_external_domain_visible():
    m = masking.Masker()
    masked = m.mask("downloaded from evil-c2.example.net")
    assert "evil-c2.example.net" in masked     # domains are IOCs, kept visible


def test_stream_unmask_split_placeholder():
    m = masking.Masker()
    masked = m.mask(r"C:\Users\analyst\x")     # produces [user_1]
    token = m.unmask("[user_1]")
    assert token == "analyst"
    # simulate the model emitting "[user_" then "1] did it" across two deltas
    su = m.unmask_stream()
    out = su.feed("report: [user_")
    out += su.feed("1] did it")
    out += su.flush()
    assert out == "report: analyst did it"


def test_short_and_generic_names_not_swept():
    m = masking.Masker()
    # "current" is generic; a 2-char name is too short to sweep
    masked = m.mask(r"C:\Users\current\x and the word administrator appears")
    assert "current" in masked
    assert "administrator" in masked
    assert m.count == 0
