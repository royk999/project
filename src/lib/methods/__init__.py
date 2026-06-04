from .activate import ActivateRule
from .add_ace import AddACERule
from .add_log import AddLogRule
from .authenticate import AuthenticateRule
from .clear_log import ClearLogRule
from .close_session import CloseSessionRule
from .create_log import CreateLogRule
from .create_row import CreateRowRule
from .create_table import CreateTableRule
from .decrypt import DecryptRule
from .decrypt_finalize import DecryptFinalizeRule
from .decrypt_init import DecryptInitRule
from .delete import DeleteRule
from .delete_method import DeleteMethodRule
from .delete_row import DeleteRowRule
from .delete_sp import DeleteSPRule
from .eauthenticate import EAuthenticateRule
from .eget import EGetRule
from .encrypt import EncryptRule
from .encrypt_finalize import EncryptFinalizeRule
from .encrypt_init import EncryptInitRule
from .end_session import EndSessionRule
from .end_transaction import EndTransactionRule
from .erase import EraseRule
from .eset import ESetRule
from .flush_log import FlushLogRule
from .gen_key import GenKeyRule
from .get import GetRule
from .get_acl import GetACLRule
from .get_clock import GetClockRule
from .get_free_rows import GetFreeRowsRule
from .get_free_space import GetFreeSpaceRule
from .get_package import GetPackageRule
from .hash import HashRule
from .hash_finalize import HashFinalizeRule
from .hash_init import HashInitRule
from .hmac import HMACRule
from .hmac_finalize import HMACFinalizeRule
from .hmac_init import HMACInitRule
from .increment_counter import IncrementCounterRule
from .issue_sp import IssueSPRule
from .next import NextRule
from .properties import PropertiesRule
from .random import RandomRule
from .reactivate import ReactivateRule
from .remove_ace import RemoveACERule
from .revert import RevertRule
from .revert_sp import RevertSPRule
from .reset_clock import ResetClockRule
from .set import SetRule
from .set_clock_high import SetClockHighRule
from .set_clock_low import SetClockLowRule
from .set_lag_high import SetLagHighRule
from .set_lag_low import SetLagLowRule
from .set_package import SetPackageRule
from .sign import SignRule
from .start_session import StartSessionRule
from .start_transaction import StartTransactionRule
from .start_trusted_session import StartTrustedSessionRule
from .stir import StirRule
from .sync_session import SyncSessionRule
from .sync_trusted_session import SyncTrustedSessionRule
from .verify import VerifyRule
from .xor import XORRule

METHOD_RULES = {
    PropertiesRule.name: PropertiesRule(),
    StartSessionRule.name: StartSessionRule(),
    SyncSessionRule.name: SyncSessionRule(),
    StartTrustedSessionRule.name: StartTrustedSessionRule(),
    SyncTrustedSessionRule.name: SyncTrustedSessionRule(),
    CloseSessionRule.name: CloseSessionRule(),
    EndSessionRule.name: EndSessionRule(),
    IssueSPRule.name: IssueSPRule(),
    DeleteSPRule.name: DeleteSPRule(),
    CreateTableRule.name: CreateTableRule(),
    DeleteRule.name: DeleteRule(),
    CreateRowRule.name: CreateRowRule(),
    DeleteRowRule.name: DeleteRowRule(),
    GetRule.name: GetRule(),
    EGetRule.name: EGetRule(),
    SetRule.name: SetRule(),
    ESetRule.name: ESetRule(),
    NextRule.name: NextRule(),
    GetFreeSpaceRule.name: GetFreeSpaceRule(),
    GetFreeRowsRule.name: GetFreeRowsRule(),
    DeleteMethodRule.name: DeleteMethodRule(),
    AuthenticateRule.name: AuthenticateRule(),
    EAuthenticateRule.name: EAuthenticateRule(),
    GetACLRule.name: GetACLRule(),
    AddACERule.name: AddACERule(),
    RemoveACERule.name: RemoveACERule(),
    RevertRule.name: RevertRule(),
    RevertSPRule.name: RevertSPRule(),
    ActivateRule.name: ActivateRule(),
    ReactivateRule.name: ReactivateRule(),
    EraseRule.name: EraseRule(),
    GenKeyRule.name: GenKeyRule(),
    GetPackageRule.name: GetPackageRule(),
    SetPackageRule.name: SetPackageRule(),
    GetClockRule.name: GetClockRule(),
    ResetClockRule.name: ResetClockRule(),
    SetClockHighRule.name: SetClockHighRule(),
    SetLagHighRule.name: SetLagHighRule(),
    SetClockLowRule.name: SetClockLowRule(),
    SetLagLowRule.name: SetLagLowRule(),
    IncrementCounterRule.name: IncrementCounterRule(),
    RandomRule.name: RandomRule(),
    StirRule.name: StirRule(),
    DecryptInitRule.name: DecryptInitRule(),
    DecryptRule.name: DecryptRule(),
    DecryptFinalizeRule.name: DecryptFinalizeRule(),
    EncryptInitRule.name: EncryptInitRule(),
    EncryptRule.name: EncryptRule(),
    EncryptFinalizeRule.name: EncryptFinalizeRule(),
    SignRule.name: SignRule(),
    VerifyRule.name: VerifyRule(),
    HashInitRule.name: HashInitRule(),
    HashRule.name: HashRule(),
    HashFinalizeRule.name: HashFinalizeRule(),
    HMACInitRule.name: HMACInitRule(),
    HMACRule.name: HMACRule(),
    HMACFinalizeRule.name: HMACFinalizeRule(),
    XORRule.name: XORRule(),
    AddLogRule.name: AddLogRule(),
    CreateLogRule.name: CreateLogRule(),
    ClearLogRule.name: ClearLogRule(),
    FlushLogRule.name: FlushLogRule(),
    StartTransactionRule.name: StartTransactionRule(),
    EndTransactionRule.name: EndTransactionRule(),
}

__all__ = ["METHOD_RULES"]
