from pydantic import BaseModel

class PRIntentLLMResponse(BaseModel):
    purpose: str
    changed_modules: list[str] = []
    risk_areas: list[str] = []
    code_law_violations_suspected: list[str] = []

class APISurfaceLLMResponse(BaseModel):
    sources: list[str] = []
    sinks: list[str] = []

class DeepScanFinding(BaseModel):
    rule_id: str
    severity: str                   # "CRITICAL" | "ADVISORY"
    line_number: int = 0
    line_range_start: int = 0       # start of vulnerable block
    line_range_end: int = 0         # end of vulnerable block
    vulnerable_code: str = ""       # exact vulnerable snippet verbatim
    explanation: str = ""
    verified_fix: str = ""
    taint_source: str = ""          # where untrusted data enters
    taint_sink: str = ""            # what dangerous operation it reaches
    requires_user_input: bool = True  # exploitable from outside?

class DeepScanLLMResponse(BaseModel):
    findings: list[DeepScanFinding] = []

class ContextScoreLLMResponse(BaseModel):
    score: float
    reason: str = ""

class NitpickItem(BaseModel):
    line: int = 0
    category: str = "style"
    comment: str = ""
    suggestion: str = ""

class NitpickLLMResponse(BaseModel):
    nitpicks: list[NitpickItem] = []
