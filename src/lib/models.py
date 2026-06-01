from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional, List

from .utils import normalize_uid


@dataclass
class MethodArgs:
    '''
    Represents the arguments for a method call, including required and optional arguments.

    Attributes:
        required: A dictionary containing the required arguments for the method call.
        optional: A dictionary containing the optional arguments for the method call.
    '''
    required: Dict[str, Any] = field(default_factory=dict)
    optional: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "MethodArgs":
        '''
        Creates a MethodArgs instance from a dictionary representation.
        Args:
            data: A dictionary containing the keys "required" and "optional" to construct the MethodArgs.
        Returns:
            A MethodArgs instance populated with the provided data.
        '''
        if isinstance(data, list):
            optional = {}
            for item in data:
                if isinstance(item, dict):
                    optional.update(item)
            return cls(required={}, optional=optional)
        if not isinstance(data, dict):
            return cls()
        return cls(required=data.get("required") or {}, optional=data.get("optional") or {})


@dataclass
class MethodCall:
    '''
    Represents a method call, including the method name, an optional UID, and the arguments for the method.

    Attributes:
        name: The name of the method being called.
        uid: An optional unique identifier for the method call.
        args: A MethodArgs object containing the required and optional arguments for the method call.
    '''
    name: str
    uid: Optional[str]
    args: MethodArgs

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MethodCall":
        '''
        Creates a MethodCall instance from a dictionary representation.
        Args:
            data: A dictionary containing the keys "name", "uid", and "args" to construct the MethodCall.
        Returns:
            A MethodCall instance populated with the provided data.
        '''
        return cls(
            name=data.get("name"),
            uid=normalize_uid(data.get("uid")),
            args=MethodArgs.from_dict(data.get("args")),
        )


@dataclass
class InvokingId:
    '''
    Represents the identity of the entity invoking a method, including an optional UID, name, and type.
    
    Attributes:
        uid: An optional unique identifier for the invoking entity.
        name: An optional name for the invoking entity.
        type: An optional type for the invoking entity, which can be used to categorize or differentiate between different kinds of entities invoking methods.
    '''
    uid: Optional[str]
    name: Optional[str]
    type: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "InvokingId":
        '''
        Creates an InvokingId instance from a dictionary representation.
        Args:
            data: A dictionary containing the keys "uid", "name", and "type" to construct the InvokingId.
        Returns:
            An InvokingId instance populated with the provided data.
        '''
        data = data or {}
        return cls(uid=normalize_uid(data.get("uid")), name=data.get("name"), type=data.get("type"))


@dataclass
class MethodInput:
    '''
    Represents the input for a method call, including the method details, invoking ID, and any status codes.

    Attributes:
        method: A MethodCall object containing the name, UID, and arguments of the method being called.
        invoking_id: An InvokingId object containing the UID, name, and type of the entity invoking the method.
        status_codes: An optional string representing any status codes associated with the method call.
    '''
    method: MethodCall
    invoking_id: InvokingId
    status_codes: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MethodInput":
        return cls(
            method=MethodCall.from_dict(data.get("method") or {}),
            invoking_id=InvokingId.from_dict(data.get("invoking_id")),
            status_codes=data.get("status_codes"),
        )


@dataclass
class CommandInput:
    '''
    Represents a command input, including the command name and its arguments.

    Attributes:
        command: The name of the command being executed.
        args: A dictionary containing the arguments for the command.
    '''
    command: str
    args: Dict[str, Any]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CommandInput":
        return cls(command=data.get("command"), args=data.get("args") or {})


@dataclass
class InputRecord:
    '''
    Represents the input record for a test case step. It can contain either a method call or a command, along with the invoking ID and any status codes.

    Attributes:
        method: An optional MethodInput object representing the method call details.
        command: An optional CommandInput object representing the command details.
    '''
    method: Optional[MethodInput] = None
    command: Optional[CommandInput] = None

    @property
    def kind(self) -> str:
        return "method" if self.method is not None else "command"

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "InputRecord":
        if "method" in data:
            return cls(method=MethodInput.from_dict(data), command=None)
        return cls(method=None, command=CommandInput.from_dict(data))


@dataclass
class OutputRecord:
    '''
    Represents the output record for a test case step.

    Attributes:
        data: A dictionary containing the output data. This can include keys such as "status_codes", "method", "return_values", and "command", depending on the context of the method call or command execution that produced this output.
    '''
    data: Dict[str, Any]

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "OutputRecord":
        return cls(data=data or {})

    @property
    def status_codes(self) -> Optional[str]:
        return self.data.get("status_codes")

    @property
    def method(self) -> Optional[Dict[str, Any]]:
        return self.data.get("method")

    @property
    def return_values(self) -> Any:
        return self.data.get("return_values")

    @property
    def command(self) -> Optional[str]:
        return self.data.get("command")

    @property
    def args(self) -> Optional[Dict[str, Any]]:
        return self.data.get("args")


@dataclass
class TestcaseStep:
    '''
    Represents a single step in the test case.

    Attributes:
        index: The index of the step in the test case.
        input: The input record for the step, which can be either a method call or a command.
        output: The expected output record for the step, containing the data to validate against.
    '''
    index: int
    input: InputRecord
    output: OutputRecord

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TestcaseStep":
        '''
        Creates a TestcaseStep instance from a dictionary representation.
        Args:
            data: A dictionary containing the keys "index", "input", and "output" to construct the TestcaseStep.
        Returns:
            A TestcaseStep instance populated with the provided data.
        '''
        return cls(
            index=data.get("index", 0),
            input=InputRecord.from_dict(data.get("input") or {}),
            output=OutputRecord.from_dict(data.get("output")),
        )


@dataclass
class ValidationResult:
    '''
    Represents the result of validating a single step against the expected output.

    Attributes:
        valid: A boolean indicating whether the step's output matches the expected output.
        errors: A list of error messages if the validation failed.
        warnings: A list of warning messages if there are any non-critical issues with the validation.
        expected_output: The expected output data that was used for validation.
        normalized_output: The normalized output data that was produced by the method or command execution, used for comparison against the expected output.
    '''
    valid: bool
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    expected_output: Optional[Dict[str, Any]] = None
    normalized_output: Optional[Dict[str, Any]] = None
