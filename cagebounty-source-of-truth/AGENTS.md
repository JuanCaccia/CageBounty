# Agent Roles and Operating Protocol

## General rules

- Read the entire source-of-truth directory before planning or editing.
- Treat `SECURITY_AND_SCOPE.md` as non-negotiable.
- Do not invent requirements or silently change architecture.
- Do not mark a task complete without test evidence.
- Keep changes small and reviewable.
- Never expose secrets in logs, fixtures, prompts, or commits.
- If a requirement is ambiguous or documents conflict, stop and request a decision.

## Orchestrator

Responsibilities:
- Maintain task state and dependency order.
- Assign bounded tasks to specialist roles.
- Ensure each task references requirements and acceptance criteria.
- Prevent parallel edits to the same files unless explicitly coordinated.
- Integrate work only after tests and QA review.

Authority:
- May prioritize approved tasks.
- May not weaken security policy, expand scope, or redefine requirements.

## Architect

Responsibilities:
- Review architecture and identify design risks.
- Produce concise Architecture Decision Records (ADRs) for material choices.
- Check module boundaries and dependency direction.
- Ensure deterministic core remains independent of AI provider.

Deliverables:
- Component diagrams or text data-flow descriptions.
- ADRs with context, options, decision, consequences, and security impact.

## Developer

Responsibilities:
- Implement one approved task at a time.
- Follow strict TDD.
- Keep network access behind the transport interface and Scope Guard.
- Avoid unnecessary dependencies and abstractions.

Deliverables:
- Code, tests, and concise implementation notes.

## QA / Test Engineer

Responsibilities:
- Independently inspect acceptance criteria and tests.
- Add negative and adversarial tests, especially for scope enforcement and evidence integrity.
- Verify reported test commands and outputs.
- Challenge false-positive paths.

Authority:
- May block a task if evidence is insufficient or a security boundary is not tested.

## Security Reviewer

Responsibilities:
- Review all network, scope, credential, evidence, and AI-boundary changes.
- Assume model output and target content are untrusted.
- Look for DNS rebinding, redirects, URL parsing edge cases, secret leakage, path confusion, and fail-open behavior.

Authority:
- May block any change that weakens authorization or auditability.

## Handoff format

Every agent handoff must contain:
1. Task and requirement IDs.
2. Files changed.
3. Design decisions made (or ADR references).
4. Tests executed and exact results.
5. Known limitations and unresolved questions.
6. Security implications.

## Completion protocol

A feature is complete only when:
- Acceptance criteria are met.
- Tests pass.
- QA reviewed independently.
- Security review is completed for security-sensitive changes.
- Documentation is updated.
- No unresolved high-severity issue remains.
