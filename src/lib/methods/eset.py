from __future__ import annotations

from typing import Any, Dict

from .set import SetRule
from ..models import MethodInput
from ..state import OpalState
from ..uids import MethodUID


class ESetRule(SetRule):
    name = "ESet"
    """
    Logic:
        SET_METHOD_UID override:
            use ESet method UID 0000000600000007 for inherited Set method-UID validation.
        _expected_status():
            first run SetRule._expected_status(), including UID, session, write flag, target, Values, locking, authority, C_PIN, and ACL checks.
            if inherited status is not SUCCESS, return that status unchanged.
            if the request is otherwise valid, return NOT_AUTHORIZED because this model has Set access-control associations but not ESet associations.
        validate_output():
            inherit SetRule.validate_output(), so status and return_values rules are identical to Set.
        apply_input_and_output():
            always return without mutating rows, byte tables, PIN tries, or locking-range state.
    """
    SET_METHOD_UID = MethodUID.ESET

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        status = super()._expected_status(request, state)
        if status != "SUCCESS":
            return status

        # Opal SP MethodID preconfiguration includes Set, not ESet. Once the
        # invocation is otherwise well-formed, the missing access-control
        # association makes ESet not invocable for this Opal model.
        return "NOT_AUTHORIZED"

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        return
