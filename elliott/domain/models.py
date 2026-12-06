from dataclasses import dataclass


@dataclass(frozen=True)
class TrackVerdict:
    track_id: int
    track_name: str
    plan_summary: str
    algorithm_spec: str
    passed: bool
    status: str
    elapsed_ms: float
    time_budget_ms: float
    blind_mode: bool
    violations: list[str]
    remediation_steps: list[str]


@dataclass(frozen=True)
class ExecutionReport:
    ok: bool
    duration_ms: float
    peak_memory_kb: float
    input_types: dict[str, str]
    output_type: str
    raw_traceback: str
    error_type: str
    error_line: int | None
    error_source_line: str
    remediation: str


@dataclass(frozen=True)
class MutantResult:
    file: str
    line: int
    mutation_desc: str
    killed: bool


@dataclass(frozen=True)
class MutationReport:
    total_mutants: int
    killed: int
    survived: int
    score_pct: float
    passed: bool
    survived_details: list[MutantResult]
