# Pull Request Template

## Description

<!-- Briefly describe the changes in this pull request. -->

### Related Issues

<!-- Link related issues: Closes #123 -->

## Type of Change

- [ ] Bug fix (non-breaking change which fixes an issue)
- [ ] New feature (non-breaking change which adds functionality)
- [ ] Breaking change (fix or feature that would cause existing functionality to not work as expected)
- [ ] Documentation update
- [ ] Refactor / chore

## Checklist

- [ ] I performed a self-review of my own code
- [ ] I documented non-obvious intent / constraints in comments
- [ ] I added or updated tests that prove the change works
- [ ] All tests pass locally (`./scripts/verify.sh`)
- [ ] No secret, `.env`, credential, `*.sql` or large binary is included
- [ ] New dependencies are compatible with the project license (Apache-2.0)
- [ ] No unresolved security / license alert from this change (Dependabot / secret scanning)
- [ ] `CHANGELOG.md` updated under `[Unreleased]`

## Security Impact

<!-- Does this change affect policy evaluation, blocking decisions, approval flow, or audit output? -->

- [ ] This change does not affect fail-closed behaviour
- [ ] This change affects fail-closed behaviour and the impact is described above

## Screenshots (if appropriate)

<!-- Add screenshots of TUI or CLI output changes -->

## Notes for Reviewers

<!-- Anything extra you want the reviewer to know -->
