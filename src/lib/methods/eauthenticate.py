from __future__ import annotations

from typing import Any, Dict, Tuple

from .authenticate import AuthenticateRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid
from ..uids import MethodUID


class EAuthenticateRule(AuthenticateRule):
    name = "EAuthenticate"
    """
    Logic:
        expected_output():
            normalize request.method.uid.
            if it exists and is not EAuthenticate UID 000000060000000C, expect INVALID_PARAMETER with empty return_values.
            otherwise temporarily rewrite request.method.uid to Authenticate UID 000000060000001C.
            temporarily rename this rule to Authenticate so inherited messages and helper logic use Authenticate semantics.
            call AuthenticateRule.expected_output(), then restore the original UID and rule name.
        validate_output():
            temporarily rewrite the method UID/name in the same way.
            call AuthenticateRule.validate_output() against the expected output.
            always restore the original UID and name afterward.
        apply_input_and_output():
            if method.uid exists and is not 000000060000000C, do nothing.
            otherwise translate to Authenticate UID/name, run Authenticate state updates, then restore the original request/rule fields.
    """
    METHOD_UID = MethodUID.EAUTHENTICATE
    AUTHENTICATE_METHOD_UID = MethodUID.AUTHENTICATE

    def _as_authenticate(self, request: MethodInput) -> Tuple[str | None, str]:
        original_uid = request.method.uid
        original_name = self.name
        request.method.uid = self.AUTHENTICATE_METHOD_UID
        self.name = AuthenticateRule.name
        return original_uid, original_name

    def _restore(self, request: MethodInput, original_uid: str | None, original_name: str) -> None:
        request.method.uid = original_uid
        self.name = original_name

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.METHOD_UID:
            return self._empty_result("INVALID_PARAMETER")

        original_uid, original_name = self._as_authenticate(request)
        try:
            return super().expected_output(request, state)
        finally:
            self._restore(request, original_uid, original_name)

    def validate_output(
        self,
        request: MethodInput,
        normalized_output: Dict[str, Any],
        expected: Dict[str, Any],
        state: OpalState,
    ) -> Tuple[list, list]:
        original_uid, original_name = self._as_authenticate(request)
        try:
            return super().validate_output(request, normalized_output, expected, state)
        finally:
            self._restore(request, original_uid, original_name)

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.METHOD_UID:
            return

        original_uid, original_name = self._as_authenticate(request)
        try:
            super().apply_input_and_output(request, normalized_output, state)
        finally:
            self._restore(request, original_uid, original_name)
