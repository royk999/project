from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import CommandRule
from ..models import CommandInput
from ..state import OpalState


class ProtocolEventRule(CommandRule):
    name = ""
    """
    Logic:
        required_output_schema():
            require command, result, status_codes, and args dict fields for every protocol-event command.
        expected_output():
            return only {"command": self.name}; event-specific pass/fail result is not modeled here.
        validate_output():
            read normalized_output.command.
            if command exists and differs from self.name, return one command-mismatch error.
            otherwise return no errors or warnings.
        apply_input_and_output():
            append {"command": self.name, "args": request.args} to state.history.
            do not otherwise change session, streams, media, tables, or transactions in the base event rule.
    """

    def required_output_schema(self, request: CommandInput, state: OpalState) -> Dict[str, Any]:
        return {"command": self.name, "result": "string", "status_codes": "string", "args": {"type": "dict"}}

    def expected_output(self, request: CommandInput, state: OpalState) -> Dict[str, Any]:
        return {"command": self.name}

    def validate_output(
        self,
        request: CommandInput,
        normalized_output: Dict[str, Any],
        expected: Dict[str, Any],
        state: OpalState,
    ) -> Tuple[list, list]:
        command = normalized_output.get("command")
        if command and command != self.name:
            return [f"{self.name} output command mismatch"], []
        return [], []

    def apply_input_and_output(self, request: CommandInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        state.history.append({"command": self.name, "args": request.args})


class PowerCycleRule(ProtocolEventRule):
    name = "PowerCycle"
    """
    Logic:
        Validation:
            inherit ProtocolEventRule validation, so output.command must be absent or exactly "PowerCycle".
        apply_input_and_output():
            clear state.session, removing host/TPer session ids, active SP, write flag, authentication, authority, and challenge data.
            clear encrypt, decrypt, hash, and hmac stream maps.
            set state.transaction_depth to 0.
            append {"command": "PowerCycle"} to state.history without request args.
    """

    def apply_input_and_output(self, request: CommandInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        state.session.clear()
        state.streams.encrypt.clear()
        state.streams.decrypt.clear()
        state.streams.hash.clear()
        state.streams.hmac.clear()
        state.transaction_depth = 0
        state.history.append({"command": self.name})


class StackResetRule(PowerCycleRule):
    name = "StackReset"
    """
    Logic:
        Validation:
            inherit PowerCycle/ProtocolEvent validation, so output.command must be absent or exactly "StackReset".
        apply_input_and_output():
            use PowerCycleRule.apply_input_and_output through inheritance.
            therefore clear session, all stream maps, and transaction depth, then append {"command": "StackReset"}.
    """


class StartTransactionBurstRule(ProtocolEventRule):
    name = "StartTransactionBurst"
    """
    Logic:
        Validation:
            inherit ProtocolEventRule validation, so output.command must be absent or exactly "StartTransactionBurst".
        apply_input_and_output():
            read request.args["count"], then request.args["Count"], then default to 1.
            try to convert the value to int; if conversion fails, use increment = 1.
            add max(increment, 1) to state.transaction_depth, so zero/negative counts still increase by one.
            append {"command": "StartTransactionBurst", "depth": state.transaction_depth} to history.
    """

    def apply_input_and_output(self, request: CommandInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        count = request.args.get("count") or request.args.get("Count") or 1
        try:
            increment = int(count)
        except (TypeError, ValueError):
            increment = 1
        state.transaction_depth += max(increment, 1)
        state.history.append({"command": self.name, "depth": state.transaction_depth})


class MalformedComPacketHeaderRule(ProtocolEventRule):
    name = "MalformedComPacketHeader"
    """
    Logic:
        Validation:
            inherit ProtocolEventRule validation, so output.command must be absent or exactly "MalformedComPacketHeader".
        apply_input_and_output():
            inherit the base event behavior.
            append the event name and original request args to history.
            do not clear sessions, streams, transactions, tables, media, or ACL state.
    """


class UnexpectedTokenOutsideMethodRule(ProtocolEventRule):
    name = "UnexpectedTokenOutsideMethod"
    """
    Logic:
        Validation:
            inherit ProtocolEventRule validation, so output.command must be absent or exactly "UnexpectedTokenOutsideMethod".
        apply_input_and_output():
            inherit the base event behavior.
            append the event name and original request args to history only.
            leave active session and transaction depth unchanged because the token was outside a method.
    """


class UnexpectedTokenInMethodHeaderRule(ProtocolEventRule):
    name = "UnexpectedTokenInMethodHeader"
    """
    Logic:
        Validation:
            inherit ProtocolEventRule validation, so output.command must be absent or exactly "UnexpectedTokenInMethodHeader".
        apply_input_and_output():
            clear state.session completely.
            set state.transaction_depth to 0.
            do not clear encrypt/decrypt/hash/hmac streams in this rule.
            append {"command": "UnexpectedTokenInMethodHeader"} to history.
    """

    def apply_input_and_output(self, request: CommandInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        state.session.clear()
        state.transaction_depth = 0
        state.history.append({"command": self.name})


class InvalidIFSENDTransferLengthRule(ProtocolEventRule):
    name = "InvalidIFSENDTransferLength"
    """
    Logic:
        Validation:
            inherit ProtocolEventRule validation, so output.command must be absent or exactly "InvalidIFSENDTransferLength".
        apply_input_and_output():
            inherit the base event behavior.
            append the event name and original request args to history only.
            no other modeled state changes are inferred from this event.
    """


class IFRECVWithInvalidSessionIDRule(ProtocolEventRule):
    name = "IF_RECV_WithInvalidSessionID"
    """
    Logic:
        Validation:
            inherit ProtocolEventRule validation, so output.command must be absent or exactly "IF_RECV_WithInvalidSessionID".
        apply_input_and_output():
            inherit the base event behavior.
            append the event name and original request args to history only.
            leave the current modeled session unchanged even though the command name says the received session id was invalid.
    """

