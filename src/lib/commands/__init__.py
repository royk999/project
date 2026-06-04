from .read import ReadRule
from .protocol_events import (
    IFRECVWithInvalidSessionIDRule,
    InvalidIFSENDTransferLengthRule,
    MalformedComPacketHeaderRule,
    PowerCycleRule,
    StackResetRule,
    StartTransactionBurstRule,
    UnexpectedTokenInMethodHeaderRule,
    UnexpectedTokenOutsideMethodRule,
)
from .write import WriteRule

COMMAND_RULES = {
    ReadRule.name: ReadRule(),
    WriteRule.name: WriteRule(),
    PowerCycleRule.name: PowerCycleRule(),
    StackResetRule.name: StackResetRule(),
    StartTransactionBurstRule.name: StartTransactionBurstRule(),
    MalformedComPacketHeaderRule.name: MalformedComPacketHeaderRule(),
    UnexpectedTokenOutsideMethodRule.name: UnexpectedTokenOutsideMethodRule(),
    UnexpectedTokenInMethodHeaderRule.name: UnexpectedTokenInMethodHeaderRule(),
    InvalidIFSENDTransferLengthRule.name: InvalidIFSENDTransferLengthRule(),
    IFRECVWithInvalidSessionIDRule.name: IFRECVWithInvalidSessionIDRule(),
}

__all__ = ["COMMAND_RULES"]
