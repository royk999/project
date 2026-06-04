# 06_05_3 Raw Stale Pattern Plan

## Goal
- Avoid accepting raw Read/Write behavior from stale state after key or range changes.
- Detect common stale-media patterns in twisted but ordinary trajectories.

## Scope
- Track when raw I/O evidence becomes stale.
- Make Read/Write verdicts more conservative when stale raw evidence is the only support.

## Likely Touchpoints
- `mingeon/project/src/lib/state.py`
- `mingeon/project/src/lib/commands/read.py`
- `mingeon/project/src/lib/commands/write.py`
- `mingeon/project/src/lib/methods/set.py`
- `mingeon/project/src/lib/methods/gen_key.py`

## Validation Outline
- Test raw Read/Write after range, key, or auth changes.
- Compare against cases where raw access should still be allowed.

