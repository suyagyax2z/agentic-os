## What and why

## Checklist
- [ ] Does this change who can do what (privilege, policy, permissions)?
- [ ] Does it add a dependency? (reviewed with cargo deny/audit)
- [ ] Does it add `unsafe`? Is there a `// SAFETY:` comment?
- [ ] Does it `unwrap()` on input an agent controls?
- [ ] Are there tests, including a "deny" case?
- [ ] Does it need an ADR or docs update?
