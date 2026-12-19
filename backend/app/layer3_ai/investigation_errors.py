"""Safe failure codes for investigation adapters; exception text may contain private data."""


class InvestigationFailure(RuntimeError):
    def __init__(self, failure_code: str, *, diagnostic: str | None = None):
        self.failure_code = failure_code
        self.diagnostic = diagnostic
        super().__init__(failure_code)
