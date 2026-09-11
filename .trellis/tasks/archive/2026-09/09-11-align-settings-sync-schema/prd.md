# Align settings sync schema with client categories

## Goal

Keep the backend settings sync allowlist aligned with the desktop client's sync categories.

## Requirements

- Remove settings keys from categories where the client does not sync them.
- Preserve support for all current named sync categories and newly added settings keys.
- Add regression coverage for the corrected category boundary.

## Acceptance Criteria

- [ ] `download` rejects `no-proxy` while `network` continues to accept it.
- [ ] Existing settings schema tests pass.
- [ ] Backend type checking passes.

## Notes

- Keep `prd.md` focused on requirements, constraints, and acceptance criteria.
- Lightweight tasks can remain PRD-only.
- For complex tasks, add `design.md` for technical design and `implement.md` for execution planning before `task.py start`.
