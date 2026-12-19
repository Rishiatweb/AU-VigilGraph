"""Safe failure codes for investigation adapters; exception text may contain private data."""


class InvestigationFailure(RuntimeError):
    def __init__(self, failure_code: str):
        self.failure_code = failure_code
        super().__init__(failure_code)
