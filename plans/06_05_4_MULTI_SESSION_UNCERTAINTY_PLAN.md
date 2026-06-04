# 06_05_4 Multi-session Uncertainty Plan

## Goal
- Represent multiple open sessions and uncertain session IDs.
- Make session-dependent method outcomes less brittle under tangled trajectories.

## Scope
- Track open sessions by SP/session identifier where possible.
- Add uncertainty state when invoking/session IDs are missing, stale, or ambiguous.
- Preserve conservative behavior for `StartSession`, `Authenticate`, `Set`, `Get`, `Reset`, and `EndSession`.

## Likely Touchpoints
- `mingeon/project/src/lib/state.py`
- `mingeon/project/src/lib/methods/start_session.py`
- `mingeon/project/src/lib/methods/authenticate.py`
- `mingeon/project/src/lib/methods/end_session.py`
- `mingeon/project/src/lib/methods/sync_session.py`
- `mingeon/project/src/lib/commands/protocol_events.py`

## Validation Outline
- Test interleaved sessions and unknown invoking IDs.
- Check that single-session simple cases keep previous behavior.

