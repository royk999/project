from __future__ import annotations

from typing import Iterable, List, Optional

from .commands import COMMAND_RULES
from .llm import LLMClient, NoOpLLMClient
from .methods import METHOD_RULES
from .models import TestcaseStep, ValidationResult
from .state import OpalState


class RuleEngine:
    '''
    The RuleEngine is responsible for applying a sequence of steps to an OpalState, using defined rules for methods and commands. It uses an LLMClient to normalize outputs according to the required schemas defined in the rules.
    '''
    def __init__(self, llm: Optional[LLMClient] = None) -> None:
        self.llm = llm or NoOpLLMClient()
    
    def normalize_input(self, data: dict) -> TestcaseStep:
        '''
        Normalizes the input data for a test case step using the LLMClient, ensuring it conforms to the expected schema for a TestcaseStep. It defines the required structure for the method and command inputs, as well as their arguments, and then uses the LLMClient to normalize the raw input data accordingly before converting it into a TestcaseStep object.
        Args:
            data: A dictionary representing the raw input data for a test case step, which may include details for either a method call or a command execution.
        Returns:
            A TestcaseStep object created from the normalized input data.
        '''
        if "method" not in data["input"] and "command" not in data["input"]:
            assert False, "input must contain either method or command" # placeholder
        
        if "method" in data["input"]:
            normalized_data = self.llm.normalize(data["input"], {
                "method": {
                    "name": "string",
                    "uid": "string",
                    "args": {
                        "required": {"type": "dict"},
                        "optional": {"type": "dict"},
                    },
                },
                "invoking_id": {
                    "uid": "string",
                    "name": "string",
                    "type": "string",
                },
                "status_codes": "string",
            }, context={
                "role": "input",
                "entity": "method",
                "allowed_names": list(METHOD_RULES.keys()),
                "step": "input processing for method",
            })
            data["input"] = normalized_data
            return TestcaseStep.from_dict(data)
        
        if "command" in data["input"]:
            normalized_data = self.llm.normalize(data["input"], {
                "command": "string",
                "args": {"type": "dict"},
            }, context={
                "role": "input",
                "entity": "command",
                "allowed_names": list(COMMAND_RULES.keys()),
                "step": "input processing for command",
            })
            data["input"] = normalized_data
            return TestcaseStep.from_dict(data)

        assert False, "input must contain either method or command" # placeholder

    def apply_step(self, step: TestcaseStep, state: OpalState, is_output_reliable: bool) -> ValidationResult:
        '''
        Applies the given step to the provided state and returns the validation result. It determines whether the step is a method call or a command, retrieves the appropriate rule, and executes it.
        Args:
            step: The TestcaseStep to apply.
            state: The current OpalState to apply the step to.
            is_output_reliable: A boolean indicating whether the output is reliable.
        Returns:
            A ValidationResult indicating whether the step was valid, along with any errors or warnings.
        '''
        if step.input.method is not None:
            method_name = step.input.method.method.name
            rule = METHOD_RULES.get(method_name)
            if not rule:
                return ValidationResult(valid=False, errors=[f"Unsupported method: {method_name}"])
            return rule.run(step.input.method, step.output.data, state, self.llm, is_output_reliable)

        command_name = step.input.command.command
        rule = COMMAND_RULES.get(command_name)
        if not rule:
            return ValidationResult(valid=False, errors=[f"Unsupported command: {command_name}"])
        return rule.run(step.input.command, step.output.data, state, self.llm, is_output_reliable)


def parse_steps(raw: Iterable[dict]) -> List[TestcaseStep]:
    '''
    Parses a list of dictionaries into a list of TestcaseStep objects.
    Args:
        raw: An iterable of dictionaries representing the test case steps.
    Returns:
        A list of TestcaseStep objects.
    '''
    return [TestcaseStep.from_dict(item) for item in raw]


def validate_last(
    raw: Iterable[dict], 
    state: Optional[OpalState] = None, 
    llm: Optional[LLMClient] = None
) -> ValidationResult:
    '''
    Validates the last step in the provided raw steps against the expected output, applying all previous steps to the state. It initializes a RuleEngine with the given LLMClient, applies all steps except the last one to the state, and then applies the last step while returning its validation result.
    Args:
        raw: An iterable of dictionaries representing the test case steps.
        state: An optional OpalState to use as the initial state for applying the steps. If not provided, a new OpalState will be created.
        llm: An optional LLMClient to use for normalizing outputs according to the required schemas. If not provided, a NoOpLLMClient will be used.
    '''
    engine = RuleEngine(llm=llm)
    state = state or OpalState()
    steps = parse_steps(raw)
    if not steps:
        return ValidationResult(valid=False, errors=["No steps provided"])
    for step in steps[:-1]:
        engine.apply_step(step, state)
    return engine.apply_step(steps[-1], state)
