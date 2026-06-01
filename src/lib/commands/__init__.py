from .read import ReadRule
from .write import WriteRule

COMMAND_RULES = {
    ReadRule.name: ReadRule(),
    WriteRule.name: WriteRule(),
}

__all__ = ["COMMAND_RULES"]
