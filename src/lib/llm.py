from __future__ import annotations

from typing import Any, Dict, Optional


class LLMClient:
    '''
    Interface for interacting with a language model. The main purpose of this class is to provide a method for normalizing LLM output according to a specified schema.
    '''
    def normalize(self, output: Dict[str, Any], schema: Dict[str, Any], context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        '''
        Normalize the output of the language model according to the specified schema.
        Args:
            output: The raw output from the language model.
            schema: The schema to normalize against.
            context: Optional additional context that may be useful for normalization.
        Returns:
            A dictionary containing the normalized output.
        '''
        raise NotImplementedError


class NoOpLLMClient(LLMClient):
    '''
    A no-op implementation of the LLMClient. This can be used for testing purposes or in scenarios where normalization is not needed.
    '''
    def normalize(self, output: Dict[str, Any], schema: Dict[str, Any], context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        '''
        A no-op implementation of the LLMClient normalize method.
        Args:
            output: The raw output from the language model.
            schema: The schema to normalize against.
            context: Optional additional context that may be useful for normalization.
        Returns:
            A dictionary containing the normalized output.
        '''
        return output
