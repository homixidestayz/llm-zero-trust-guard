# Threat Model

**What it protects:** tool actions (such as refunds), each user's data, and secrets in the prompt.

**Who might attack:** anonymous visitors, signed-in users, and anyone who can plant text in a document or tool result the model reads.

**Assumption:** the model can be tricked and may request anything.

**What it aims to guarantee**, for tools routed through the executor and configured correctly:
- No tool runs unless the user's role and grants allow it.
- Arguments stay within declared limits.
- Actions marked for approval need a matching, single-use approval.
- Call limits apply per user, on a single server.

**Best effort only:** catching injected instructions and blocking leaked data.

**The app developer must:** verify logins, write ownership checks, decide who can approve, and never give the model a way around the executor.

**Out of scope:** a compromised server, malicious code in dependencies, model training, and limits shared across several servers.

These guarantees are the design goal, not something independently proven. Each one should have tests that try to break it, and your outside tester should get this page.
