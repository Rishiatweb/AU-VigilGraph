# Synthetic evaluation set v1

These small, hand-authored examples are separate from T1, T2, stored observations and the committee.
They are fictional scenarios, labelled by the scenario author. No third party verified the labels.
Changing a label, split, feature definition or threshold requires a new comparison and version.

- `split` is fixed before fitting. Five fictional organisations are in training and two in evaluation.
  Domains use the reserved `.example` suffix. Group and row identifiers never become predictors.
- `ownership.csv` describes the operator responsible for each host. A partner may operate a branded
  service under a customer domain. A bank may run its own service using shared hosting.
  `self` names the candidate, `other` names a hosting company, `private` means redacted and `-` is absent.
  The certificate name is under the candidate root (`in`) or an unrelated host (`out`).
  The network is dedicated (`self`) or shared. A brand token can be a full name or a short stem.
  The script expands these codes into the same attribution request used by the rule baseline.
- `environment.csv` describes the actual intended environment, including ambiguous hostnames,
  renamed portals and contradictory headers. The header, when present, represents `X-Environment`.
  The input corpus contains no certificate-tier signal. The comparator uses only the host prefix,
  title and environment header.

The script rejects repeated assets, overlapping organisations, invalid labels and incomplete class
coverage. Distinct synthetic assets can still share an identical feature vector. The report lists
such cases so they cannot be interpreted as independent new patterns. No case is used as live evidence.
