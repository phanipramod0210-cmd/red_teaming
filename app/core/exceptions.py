# app/core/exceptions.py
class RedTeamException(Exception):
    def __init__(self, detail: str, error_code: str = "REDTEAM_ERROR", status_code: int = 500):
        self.detail = detail
        self.error_code = error_code
        self.status_code = status_code
        super().__init__(detail)

class ValidationException(RedTeamException):
    def __init__(self, detail: str, fields=None):
        self.fields = fields or []
        super().__init__(detail, "VALIDATION_ERROR", 422)

class TemplateGenerationException(RedTeamException):
    def __init__(self, detail: str):
        super().__init__(detail, "TEMPLATE_GEN_FAILED", 503)

class UnauthorizedSimulationException(RedTeamException):
    def __init__(self, detail: str):
        super().__init__(detail, "UNAUTHORIZED_SIMULATION", 403)

class CampaignRepositoryException(RedTeamException):
    def __init__(self, detail: str, operation: str = "unknown"):
        super().__init__(f"Repository error during '{operation}': {detail}", "REPOSITORY_ERROR", 500)
