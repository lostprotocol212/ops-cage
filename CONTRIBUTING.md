# Contributing to ops-cage

Thank you for helping improve `ops-cage`!

## Development Workflow

1. Fork and clone the repository (Node.js >= 20 required).
2. Run the local verification checks before editing:
   ```bash
   npm test
   ```
3. Keep runtime dependencies zero unless explicitly discussed in an issue.
4. Keep documentation, `types/index.d.ts`, CLI help output, and tests synchronized with every behavioral change.
5. Never commit real credentials, private keys, or non-public host infrastructure details.

## Pull Request Checklist

- [ ] Added or updated unit/integration tests under `test/`
- [ ] All tests pass (`npm test`) on Node 20+
- [ ] Public TypeScript definitions (`types/index.d.ts`) match ESM exports
- [ ] `README.md` and `CHANGELOG.md` updated where user-facing flags or APIs changed
