"""Tests for analysis.py — evidence digest, structured extraction, heuristics, explain."""
import csv
import sys
import types

import analysis
import runs


def _no_ai_env(monkeypatch):
    for var in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "FASTIR_LLM_BASE_URL"):
        monkeypatch.delenv(var, raising=False)


class FakeRun:
    """Minimal stand-in for a runs.Run with artifacts on disk."""
    def __init__(self, out_dir, run_id="testrun"):
        self.id = run_id
        self.output_dir = out_dir
        self.options = {"engine": "modern", "packages": ["bam", "crypto"], "output_type": "csv"}


def _write_indicators(out_dir, rows):
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "_indicators.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["severity", "artifact", "detail", "timestamp_utc"])
        w.writerows(rows)


def test_availability_without_key(monkeypatch):
    _no_ai_env(monkeypatch)
    a = analysis.availability({})
    assert a["sdk_installed"] is True       # anthropic is installed in the venv
    assert a["has_key"] is False
    assert a["ai_ready"] is False
    assert a["mode"] == "heuristic"
    assert a["model"] == "claude-opus-4-8"
    assert a["provider"] == "anthropic"     # auto defaults to anthropic when nothing is set


def test_auto_provider_selection(monkeypatch):
    _no_ai_env(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    a = analysis.availability({})
    assert a["provider"] == "openai"
    assert a["model"] == analysis.DEFAULT_MODELS["openai"]
    assert a["ai_ready"] is True            # openai SDK is in requirements.txt
    assert a["mode"] == "openai"
    # both keys present -> anthropic wins
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    a = analysis.availability({})
    assert a["provider"] == "anthropic"
    assert a["mode"] == "claude"


def test_auto_local_via_base_url(monkeypatch):
    _no_ai_env(monkeypatch)
    monkeypatch.setenv("FASTIR_LLM_BASE_URL", "http://box:8000/v1")
    a = analysis.availability({})
    assert a["provider"] == "local"
    assert a["base_url"] == "http://box:8000/v1"
    assert a["mode"] == "local"             # local needs no key, only the openai SDK
    assert a["ai_ready"] is True


def test_explicit_provider_overrides_auto(monkeypatch):
    _no_ai_env(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    a = analysis.availability({"analysis_provider": "local"})
    assert a["provider"] == "local"
    assert a["base_url"] == analysis.DEFAULT_LOCAL_BASE_URL
    a2 = analysis.availability({"analysis_provider": "openai"})
    assert a2["provider"] == "openai"
    assert a2["ai_ready"] is False          # no OpenAI key resolves
    a3 = analysis.availability({"analysis_provider": "openai", "analysis_api_key": "sk-test"})
    assert a3["ai_ready"] is True


def test_model_override(monkeypatch):
    _no_ai_env(monkeypatch)
    a = analysis.availability({"analysis_provider": "local", "analysis_model": "qwen2.5"})
    assert a["model"] == "qwen2.5"


def test_extract_structured_roundtrip():
    text = ('## Verdict\nbenign\n'
            '<!--ATTACK_JSON {"verdict":"benign","confidence":"low","techniques":[]} -->')
    s = analysis._extract_structured(text)
    assert s == {"verdict": "benign", "confidence": "low", "techniques": []}


def test_extract_structured_absent():
    assert analysis._extract_structured("no machine block here") is None


def test_gather_evidence_includes_indicators(tmp_path):
    out = tmp_path / "out"
    _write_indicators(out, [["high", "crypto", "wallet present: MetaMask", "2026-01-01T00:00:00+00:00"]])
    (out / "muicache.csv").write_text("executable,application_name\nC:\\a.exe,App\n", encoding="utf-8")
    digest = analysis.gather_evidence(FakeRun(out))
    assert "TRIAGE INDICATORS" in digest
    assert "MetaMask" in digest
    assert "muicache.csv" in digest


def test_heuristic_report_and_structured(tmp_path):
    out = tmp_path / "out"
    _write_indicators(out, [
        ["high", "crypto", "Browser wallet extension MetaMask", "2026-01-01T00:00:00+00:00"],
        ["high", "pshistory", "Suspicious PowerShell (-enc): powershell -enc AAAA", ""],
        ["medium", "aiapps", "Local AI/LLM tool present: ollama", ""],
    ])
    run = FakeRun(out)
    report = analysis._heuristic_report(run, "")
    assert "## Verdict" in report
    assert "## MITRE ATT&CK mapping" in report
    structured = analysis._heuristic_structured(run)
    assert structured["verdict"] in ("benign", "suspicious", "likely-malicious")
    tids = {t["technique_id"] for t in structured["techniques"]}
    assert "T1496" in tids          # crypto → Impact
    assert any(t["tactic"] == "Execution" for t in structured["techniques"])


def test_explain_row_heuristic(tmp_path, monkeypatch):
    _no_ai_env(monkeypatch)
    out = tmp_path / "out"
    out.mkdir(parents=True)
    run = FakeRun(out)
    res = analysis.explain_row(
        run, "jumplist_lnk_targets.csv",
        ["target", "arguments"], [r"C:\Users\x\Downloads\evil.exe", "-enc AAAA"], settings={})
    assert res["mode"] == "heuristic"
    assert "LNK" in res["explanation"] or "shortcut" in res["explanation"].lower()
    assert "evil.exe" in res["explanation"]


def test_iter_analysis_sse_heuristic_emits_done(tmp_path, monkeypatch):
    _no_ai_env(monkeypatch)
    out = tmp_path / "out"
    _write_indicators(out, [["high", "crypto", "wallet", "2026-01-01T00:00:00+00:00"]])
    chunks = list(analysis.iter_analysis_sse(FakeRun(out), settings={}))
    blob = "".join(chunks)
    assert "event: meta" in blob
    assert "event: delta" in blob
    assert "event: structured" in blob
    assert "event: done" in blob


def _fake_openai_module(recorder):
    """A stand-in openai module whose streamed completion is recorded + canned."""
    text = ('## Verdict\nbenign — nothing suspicious\n'
            '<!--ATTACK_JSON {"verdict":"benign","confidence":"low","techniques":[]} -->')

    class _Completions:
        def create(self, **kwargs):
            recorder.update(kwargs)
            delta = types.SimpleNamespace
            chunks = [delta(choices=[delta(delta=delta(content=text[:15]))]),
                      delta(choices=[delta(delta=delta(content=text[15:]))]),
                      delta(choices=[])]  # e.g. a trailing usage chunk
            if kwargs.get("stream"):
                return iter(chunks)
            return delta(choices=[delta(message=delta(content=text))])

    class OpenAI:
        def __init__(self, api_key=None, base_url=None):
            recorder["client_api_key"] = api_key
            recorder["client_base_url"] = base_url
            self.chat = types.SimpleNamespace(completions=_Completions())

    mod = types.ModuleType("openai")
    mod.OpenAI = OpenAI
    return mod


def test_iter_analysis_sse_local_provider_streams(tmp_path, monkeypatch):
    _no_ai_env(monkeypatch)
    monkeypatch.setenv("FASTIR_LLM_BASE_URL", "http://127.0.0.1:11434/v1")
    recorder = {}
    monkeypatch.setitem(sys.modules, "openai", _fake_openai_module(recorder))

    out = tmp_path / "out"
    _write_indicators(out, [["high", "crypto", "wallet", "2026-01-01T00:00:00+00:00"]])
    chunks = list(analysis.iter_analysis_sse(FakeRun(out), settings={}))
    blob = "".join(chunks)

    assert '"mode": "local"' in blob        # meta event
    assert "event: delta" in blob
    assert '"verdict": "benign"' in blob    # structured event extracted from the stream
    assert "event: done" in blob
    # the OpenAI-compatible call got the right shape, with no Anthropic params leaking
    assert recorder["client_base_url"] == "http://127.0.0.1:11434/v1"
    assert recorder["client_api_key"] == "ollama"   # placeholder when no key is set
    assert recorder["model"] == analysis.DEFAULT_MODELS["local"]
    assert recorder["stream"] is True
    assert "thinking" not in recorder
    assert "output_config" not in recorder


def _fake_openai_echo_module(recorder):
    """A fake openai whose streamed reply echoes back the user's placeholders,
    so we can prove the pipeline masks on the way out and unmasks on the way in."""
    class _Completions:
        def create(self, **kwargs):
            recorder.update(kwargs)
            user = kwargs["messages"][-1]["content"]
            # echo any [user_N]/[host_N] tokens the masker inserted, plus a JSON block
            reply = ("## Verdict\nSeen in prompt: " + user.split("The selected row:")[-1].strip()
                     + '\n<!--ATTACK_JSON {"verdict":"benign","confidence":"low","techniques":[]} -->')
            delta = types.SimpleNamespace
            if kwargs.get("stream"):
                # split mid-placeholder to exercise the carry buffer
                mid = reply.find("]") + 1 if "]" in reply else len(reply) // 2
                return iter([delta(choices=[delta(delta=delta(content=reply[:mid - 1]))]),
                             delta(choices=[delta(delta=delta(content=reply[mid - 1:]))])])
            return delta(choices=[delta(message=delta(content=reply))])

    class OpenAI:
        def __init__(self, api_key=None, base_url=None):
            recorder["client_base_url"] = base_url
            self.chat = types.SimpleNamespace(completions=_Completions())

    mod = types.ModuleType("openai")
    mod.OpenAI = OpenAI
    return mod


def test_masking_applied_for_cloud_and_unmasked_in_report(tmp_path, monkeypatch):
    _no_ai_env(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    recorder = {}
    monkeypatch.setitem(sys.modules, "openai", _fake_openai_echo_module(recorder))

    out = tmp_path / "out"
    out.mkdir(parents=True)
    (out / "powershell_history.csv").write_text(
        "user,line,command\nanalyst,1,whoami\n", encoding="utf-8")
    _write_indicators(out, [["high", "bam", r"Execution: C:\Users\analyst\evil.exe from 192.168.1.5", ""]])

    settings = {"analysis_provider": "openai", "analysis_mask_pii": True}
    chunks = list(analysis.iter_analysis_sse(FakeRun(out), settings=settings))
    blob = "".join(chunks)

    # the evidence (user message) the SDK received must be masked; the system
    # prompt legitimately contains the word "analyst" so inspect only the user turn
    sent = recorder["messages"][-1]["content"]
    assert "analyst" not in sent and "192.168.1.5" not in sent
    assert "[user_" in sent and "[ip_" in sent
    # the report streamed back to the analyst is un-masked (real names restored)
    assert "analyst" in blob
    assert "[user_" not in blob
    # done event reports how many identifiers were hidden
    assert '"masked":' in blob and '"masked": 0' not in blob


def test_masking_skipped_for_local_provider(tmp_path, monkeypatch):
    _no_ai_env(monkeypatch)
    monkeypatch.setenv("FASTIR_LLM_BASE_URL", "http://127.0.0.1:11434/v1")
    recorder = {}
    monkeypatch.setitem(sys.modules, "openai", _fake_openai_echo_module(recorder))

    out = tmp_path / "out"
    out.mkdir(parents=True)
    _write_indicators(out, [["high", "bam", r"Execution: C:\Users\analyst\evil.exe", ""]])

    # masking toggle on, but local provider has no egress -> not masked
    settings = {"analysis_mask_pii": True}
    list(analysis.iter_analysis_sse(FakeRun(out), settings=settings))
    sent = recorder["messages"][-1]["content"]
    assert "analyst" in sent          # sent verbatim to the local model
    assert "[user_" not in sent


def test_availability_reports_mask_state(monkeypatch):
    _no_ai_env(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    a = analysis.availability({"analysis_provider": "openai", "analysis_mask_pii": True})
    assert a["mask_pii"] is True and a["mask_active"] is True
    b = analysis.availability({"analysis_provider": "local", "analysis_mask_pii": True})
    assert b["mask_pii"] is True and b["mask_active"] is False   # local = no egress


def test_explain_row_openai_path(tmp_path, monkeypatch):
    _no_ai_env(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    recorder = {}
    monkeypatch.setitem(sys.modules, "openai", _fake_openai_module(recorder))

    out = tmp_path / "out"
    out.mkdir(parents=True)
    res = analysis.explain_row(FakeRun(out), "muicache.csv",
                               ["executable"], [r"C:\a.exe"], settings={})
    assert res["mode"] == "openai"
    assert "Verdict" in res["explanation"]
    assert recorder["client_api_key"] == "sk-test"
    assert recorder["client_base_url"] is None      # hosted OpenAI, no override
    assert "thinking" not in recorder


def test_artifact_stem():
    assert analysis._artifact_stem("sub/_indicators.csv") == "indicators"
    assert analysis._artifact_stem("jumplist_lnk_targets.csv") == "jumplist_lnk_targets"


def test_runs_run_is_constructible(tmp_path):
    # sanity: a real runs.Run can stand in for FakeRun in analysis helpers
    opts = {"output_dir": str(tmp_path / "o"), "packages": ["bam"], "output_type": "csv", "engine": "modern"}
    run = runs.Run("rid", ["x"], opts, str(tmp_path))
    assert run.output_dir.name == "o"
