import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from orchestrecon.config import Config  # noqa: E402
from orchestrecon.context import Context  # noqa: E402
from orchestrecon.data_loader import DataLoader  # noqa: E402
from orchestrecon.findings import Finding  # noqa: E402
from orchestrecon.http import HttpClient  # noqa: E402
from orchestrecon.ratelimit import RateLimiter  # noqa: E402
from orchestrecon.runner import PipelineRunner, RunPlan, _levels  # noqa: E402
from orchestrecon.scope import ScopeGuard  # noqa: E402
from orchestrecon.stages import Stage, StageOutcome  # noqa: E402
from orchestrecon.state import RunState  # noqa: E402


class A(Stage):
    name = "a"
    def run(self, ctx):
        ctx.assets["a"] = 1
        return StageOutcome("done", {"ok": 1}, outputs=["recon/a.txt"])


class B(Stage):
    name = "b"
    deps = ("a",)
    def run(self, ctx):
        assert ctx.assets.get("a") == 1
        return StageOutcome("done", {"ok": 1},
                            findings=[Finding("finding B", "high", "test", "h", stage="b")])


def test_levels_ordering():
    lv = _levels([B(), A()])
    assert [s.name for s in lv[0]] == ["a"]
    assert [s.name for s in lv[1]] == ["b"]


def _ctx(tmp_path):
    cfg = Config.load()
    scope = ScopeGuard(["example.com", "*.example.com"])
    lim = RateLimiter(1000, 1000)
    http = HttpClient(scope, lim)
    return Context(config=cfg, scope=scope, limiter=lim, http=http,
                   data=DataLoader(tmp_path / "nodata"), target="example.com",
                   out_dir=tmp_path / "out")


def test_pipeline_runs_dag_and_collects_findings(tmp_path):
    ctx = _ctx(tmp_path)
    state = RunState(ctx.out_dir / "state.json", "example.com", "s", "c", "d", "3.0")
    report = PipelineRunner(ctx, state, RunPlan(), stage_classes=[A, B]).run()
    assert report["stats"]["total"] == 1
    assert report["findings"][0]["name"] == "finding B"
    assert state.stages["a"]["status"] == "done"
    assert (ctx.out_dir / "report" / "report.json").exists()
    assert (ctx.out_dir / "report" / "report.md").exists()


def test_only_and_skip(tmp_path):
    ctx = _ctx(tmp_path)
    state = RunState(ctx.out_dir / "state.json", "example.com", "s", "c", "d", "3.0")
    report = PipelineRunner(ctx, state, RunPlan(only={"a"}), stage_classes=[A, B]).run()
    assert report["stats"]["total"] == 0  # B skipped -> its finding not collected
    assert state.stages["a"]["status"] == "done"
