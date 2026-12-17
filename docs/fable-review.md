# Fable cryptographic review

This was an AI review of a specific revision. The
[report](cryptographic-review.md) identifies the model and the code it examined.

Independent cryptographic review with Fable of commit
[`e54a9f3`](https://github.com/AaronFaby/darkband/commit/e54a9f31fce02c2a52c480cf30c3f31490f557fa)
filed findings as [#11](https://github.com/AaronFaby/darkband/issues/11),
[#12](https://github.com/AaronFaby/darkband/issues/12), and
[#13](https://github.com/AaronFaby/darkband/issues/13).
[#14](https://github.com/AaronFaby/darkband/pull/14) addressed those findings.

The [full review report](cryptographic-review.md) describes the findings,
their resolutions and the limits of the review.

The suite 2 freeze rests on the review of byte-level formats, including wrap,
commitment, nonce, and key lifetime rules. The review also covered the CLI,
relay and enrollment code. A full product security audit falls outside the
review's scope. [Plan §8](plan.md#8-first-milestone-3-to-4-agents) records the
freeze after the findings were addressed.
