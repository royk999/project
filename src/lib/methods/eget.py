from __future__ import annotations

from typing import Any, Dict

from .get import GetRule
from ..models import MethodInput
from ..state import OpalState
from ..uids import MethodUID


class EGetRule(GetRule):
    name = "EGet"
    """
    Logic:
        GET_METHOD_UID override:
            use EGet method UID 0000000600000006 for inherited Get method-UID validation.
        _expected_status():
            first run GetRule._expected_status(), including UID, session, CellBlock, byte/object, DataStore ACL, and cached-target checks.
            if inherited status is not SUCCESS, return that status unchanged.
            if the request is otherwise valid, return NOT_AUTHORIZED because this model has Get access-control associations but not EGet associations.
        validate_output():
            inherit GetRule.validate_output(), so status and failure return_values rules are identical to Get.
        apply_input_and_output():
            always return without mutating state; EGet output is never learned into the cached model.
    """
    GET_METHOD_UID = MethodUID.EGET

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        status = super()._expected_status(request, state)
        if status != "SUCCESS":
            return status

        # Opal SP MethodID preconfiguration includes Get, not EGet. Once the
        # invocation is otherwise well-formed, the missing access-control
        # association makes EGet not invocable for this Opal model.
        return "NOT_AUTHORIZED"

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        return
