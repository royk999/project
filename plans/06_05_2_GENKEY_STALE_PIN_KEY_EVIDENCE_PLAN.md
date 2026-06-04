# 06_05_2 GenKey Stale PIN / Key Evidence Plan

## Goal
- Prevent stale cached PIN evidence after `GenKey` changes a C_PIN object.
- Track key-generation evidence enough to avoid trusting obsolete media-key assumptions.

## Scope
- Clear or downgrade PIN knowledge on relevant `GenKey` calls.
- Record key generation/version evidence for affected authorities or locking ranges.

## Likely Touchpoints
- `mingeon/project/src/lib/state.py`
- `mingeon/project/src/lib/methods/gen_key.py`
- `mingeon/project/src/lib/methods/authenticate.py`
- `mingeon/project/src/lib/commands/read.py`
- `mingeon/project/src/lib/commands/write.py`

## Validation Outline
- Test trajectories where `Authenticate` succeeds before `GenKey` but should not remain trusted after.
- Compare final verdict changes on GenKey-heavy cases.

