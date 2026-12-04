# Declaration of Sovereign Intent

> **Vox Populi, Vox Vaulthalla.**
> The voice of the people is the voice of Vaulthalla.

This is where Vaulthalla stands on cryptography and security. It binds the maintainer, every contributor and every
automated agent that works on Vaulthalla. It states intent and direction: what a given release actually provides is
described in that release's documentation and notes, and nowhere else.

## The declaration

> Our objective remains cryptographic sovereignty, not CNSA compliance or adoption of algorithms merely because an
> institutional authority recommends them.
>
> Minimize direct dependencies on government-selected cryptographic parameters and agency-designed primitives wherever
> practical. Retain mature, independently developed cryptography regardless of subsequent government standardization.
>
> Do not infer intelligence involvement without documented evidence.
>
> We are optimizing for independently verifiable security, not institutional compliance, novelty for its own sake or
> blind distrust of otherwise sound mathematics.

Cooper Larson, founder, Valkyrian Labs LLC. 3 December 2026.

## What it means

1. **Sovereignty, not compliance.** Conformance to a government or industry profile is never, by itself, a reason to
   adopt, prefer or keep an algorithm, a parameter set or a protocol. Neither is an authority's recommendation. The
   reasons that count are public: a published design rationale, open specifications, years of independent analysis, and
   parameters anyone can check.
2. **Independent origin where practical.** Between sound options, prefer cryptography designed in the open by
   independent researchers, with parameters whose generation is explained and reproducible. Keep direct dependencies on
   government-selected parameters and agency-designed primitives as few as practical.
3. **Sound mathematics stays.** Mature, independently developed cryptography is not discarded because a government
   later standardized it. Standardization is neither an endorsement nor a warning sign.
4. **Evidence, not suspicion.** No claim of interference, weakness or bad faith is made or acted on without documented
   evidence. What is not known is recorded as not known.
5. **Verifiable, not novel.** Vaulthalla uses published, reviewed constructions. It does not invent primitives or
   combiners, and nothing experimental protects production data or becomes a default before independent validation.
   Agreement among AI agents is not cryptographic validation.
6. **Exceptions are named.** Where hardware custody or outside interoperability forces a dependency this declaration
   would otherwise avoid, it is recorded as an exception with its reason, kept as narrow as possible, and never
   presented as a preference or extended quietly.
7. **No silent downgrade.** A weaker or compatibility option is used only when someone with the authority to choose it
   has chosen it. It is never automatic.
8. **The people who run Vaulthalla decide.** Their data, their keys and their choices are theirs. Nothing in Vaulthalla
   takes custody or choice away from them without their explicit and revocable consent.
9. **Claims follow the work.** No security property is claimed before the protection has shipped and been validated.

## How to apply it

For anyone, human or agent, making or reviewing a decision that touches cryptography, key custody or trust boundaries:

- "It is required for compliance" and "an authority recommends it" are not reasons. "It is new" and "it did not come
  from a government" are not reasons either. Give the technical reason, with its sources.
- A choice that adds or deepens a dependency on government-selected parameters or an agency-designed primitive needs a
  stated practical reason, and is recorded as an exception (point 6).
- This declaration sets direction for new work. Existing code is not defective merely because it predates it, and
  nothing is removed, replaced or migrated on an agent's own initiative. Such changes follow the
  [compatibility policy](docs/contributors/compatibility-policy.md): customer data, keys and recovery material stay
  recoverable, always.
- Never weaken a protection, a default or a recovery path in this declaration's name.
- Do not design a construction. If no published one fits, stop and say so.
- A change to default algorithms, key custody or a trust boundary is the maintainer's decision
  ([Security-Sensitive Work](docs/contributors/security-sensitive-work.md)). Bring the options, the evidence and a
  recommendation.
- Say what you verified and what you could not.

When this declaration and convenience disagree, the declaration wins. When it and the safety of someone's data
disagree, the data wins, and the conflict goes to the maintainer.
