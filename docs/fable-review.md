# Fable cryptographic review

Independent cryptographic review with Fable of commit
[`e54a9f3`](https://github.com/AaronFaby/darkband/commit/e54a9f31fce02c2a52c480cf30c3f31490f557fa)
filed findings as [#11](https://github.com/AaronFaby/darkband/issues/11),
[#12](https://github.com/AaronFaby/darkband/issues/12), and
[#13](https://github.com/AaronFaby/darkband/issues/13).
[#14](https://github.com/AaronFaby/darkband/pull/14) addressed those findings.

The [full review report](cryptographic-review.md) describes the findings,
their resolutions and the limits of the review.

That review covers the byte-level suite 2 formats (wrap, commitment, nonce,
and key lifetime rules). It is not a full product security audit.
Suite 2 was frozen after those findings were addressed; see
[plan §8](plan.md#8-first-milestone-3-to-4-agents).
