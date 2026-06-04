from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from ..llm import LLMClient
from ..models import MethodInput, ValidationResult
from ..state import OpalState
from ..utils import normalize_output_to_schema


class MethodRule:
    '''
    Base class for defining rules for validating and applying the output of method calls in the Opal system.

    Attributes:
        name: A string representing the name of the method that this rule applies to.
    '''
    name: str = ""
    UNKNOWN_REASON_KEY = "_unknown_reason"

    def unknown_expected(self, reason: str) -> Dict[str, Any]:
        return {self.UNKNOWN_REASON_KEY: reason}

    def is_unknown_expected(self, expected: Optional[Dict[str, Any]]) -> bool:
        return bool(isinstance(expected, dict) and expected.get(self.UNKNOWN_REASON_KEY))

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        '''
        Returns the schema that defines the required structure of the output for this method.
        Args:
            request: The MethodInput object containing the details of the method call.
            state: The current OpalState object representing the state of the system before applying the method output.
        Returns:
            A dictionary representing the required output schema for this method.
        '''
        return {}
    
    def normalize_output(self, output: Any, schema: Dict[str, Any], llm: LLMClient) -> Dict[str, Any]:
        '''
        Normalizes the raw output data produced by the method execution according to the required output schema.
        It will be overridden by specific method rules if they require custom normalization logic, but by default it uses the LLMClient's normalize function to conform the output to the required schema.
        Args:
            output: The raw output data produced by the method execution.
            schema: The required output schema for this method.
            llm: An instance of the LLMClient used for normalizing the output data.
        Returns:
            A dictionary representing the normalized output data that conforms to the required output schema.
        '''
        normalized = normalize_output_to_schema(output, schema)
        if normalized is not None:
            return normalized
        return llm.normalize(
            output,
            schema,
            {
                "role": "output",
                "entity": "method",
                "method": self.name,
            },
        )

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        '''
        Returns the expected output for this method based on the request and system state.
        Args:
            request: The MethodInput object containing the details of the method call.
            state: The current OpalState object representing the state of the system before applying the method output.
        Returns:
            A dictionary representing the expected output for this method.
        '''
        return {}

    def apply_input_and_output(
        self, 
        request: MethodInput, 
        output: Dict[str, Any], 
        state: OpalState
    ) -> Optional[Tuple[list, list]]:
        '''
        Applies the method input and output to the system state. This function can be used to update the state based on both the input and output of the method call, which can be useful for methods where the output gives useful information because the context of before steps is not enough to determine how to update the state.
        Args:
            request: The MethodInput object containing the details of the method call.
            output: The normalized output data produced by the method execution.
            state: The current OpalState object representing the state of the system before applying the method output.
        '''
        return None

    def validate_output(
        self,
        request: MethodInput,
        normalized_output: Dict[str, Any],
        expected: Dict[str, Any],
        state: OpalState,
    ) -> Tuple[list, list]:
        '''
        Validates the normalized output of the method against the expected output and the system state.
        Args:
            request: The MethodInput object containing the details of the method call.
            normalized_output: The normalized output of the method.
            expected: The expected output for this method.
            state: The current OpalState object representing the state of the system before applying the method output.
        Returns:
            A tuple containing a list of error messages if the validation failed and a list of warning messages if there are any non-critical issues with the validation.
        '''
        return [], []

    def run(
        self,
        request: MethodInput,
        output: Dict[str, Any],
        state: OpalState,
        llm: LLMClient,
        is_output_reliable: bool,
    ) -> ValidationResult:
        '''
        Executes the validation and application of the method output.
        Args:
            request: The MethodInput object containing the details of the method call.
            output: The raw output data produced by the method execution.
            state: The current OpalState object representing the state of the system before applying the method output.
            llm: An instance of the LLMClient used for normalizing the output data according to the required output schema.
        Returns:
            A ValidationResult object containing the results of the validation, including whether the output is valid, any error messages, any warning messages, the expected output, and the normalized output.
        '''
        schema = self.required_output_schema(request, state)
        normalized = self.normalize_output(output, schema, llm)
        
        if is_output_reliable:
            errors, warnings = self.apply_input_and_output(request, normalized, state) or ([], [])
            expected = None
        else:
            expected = self.expected_output(request, state)
            if self.is_unknown_expected(expected):
                return ValidationResult(
                    valid=True,
                    errors=[],
                    warnings=[f"{self.name} validation skipped: {expected[self.UNKNOWN_REASON_KEY]}"],
                    expected_output=expected,
                    normalized_output=normalized,
                )
            errors, warnings = self.validate_output(request, normalized, expected, state)
            if not errors:
                self.apply_input_and_output(request, normalized, state)
        
        return ValidationResult(
            valid=len(errors) == 0,
            errors=errors,
            warnings=warnings,
            expected_output=expected,
            normalized_output=normalized,
        )
