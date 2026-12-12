# CageBounty — Source of Truth

CageBounty is an AI-assisted, evidence-first security research assistant. Its initial scope is **Broken Access Control / IDOR verification** against explicitly authorized targets and controlled test identities.

## Documents

1. `PROJECT_CHARTER.md` — goals, non-goals, users, and success criteria.
2. `REQUIREMENTS.md` — functional and non-functional requirements with acceptance criteria.
3. `ARCHITECTURE.md` — components, boundaries, data flow, and interfaces.
4. `SECURITY_AND_SCOPE.md` — mandatory safety model and authorization rules.
5. `DATA_MODEL.md` — persistent entities and evidence integrity.
6. `TEST_STRATEGY.md` — TDD rules, test layers, and verification cases.
7. `ROADMAP.md` — milestones and definition of done.
8. `AGENTS.md` — agent roles, authority boundaries, and handoffs.
9. `MEGA_PROMPT.md` — initial instruction to give the coding harness.

## Precedence

If documents conflict, apply this order:

1. `SECURITY_AND_SCOPE.md`
2. `PROJECT_CHARTER.md`
3. `REQUIREMENTS.md`
4. `ARCHITECTURE.md`
5. `DATA_MODEL.md`
6. `TEST_STRATEGY.md`
7. `ROADMAP.md`
8. `AGENTS.md`

Do not silently resolve a material contradiction. Stop, report it, and request a decision.

## MVP safety boundary

The MVP must default to a local mock target and must not perform active testing against public internet hosts. Any future live-target mode requires an explicit, separately reviewed authorization workflow, target allowlist, program-policy constraints, rate limits, and a human confirmation gate. No destructive tests, denial-of-service, credential attacks, data exfiltration, persistence, or privilege escalation beyond controlled proof-of-concept are in scope.

## Getting started

Give `MEGA_PROMPT.md` to the harness and make the entire directory available as project context. The harness should first inspect all documents, produce a plan and architecture decisions, and wait for approval before implementing beyond the initial scaffold.
