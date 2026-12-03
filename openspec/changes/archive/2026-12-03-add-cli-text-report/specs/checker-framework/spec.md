# Spec Delta

## MODIFIED Requirements

### Requirement: Finding contents
Every finding SHALL contain: the checker name, the file path (and line, if known), the component (`kex`, `signature`, `cipher`, `mac`, `hash` or `key`), the algorithm name as found, the key size if applicable, the rating, the hint text, the rule source IDs, and whether it is a summary finding (an overview of several findings, such as "post-quantum key exchange offered").

#### Scenario: Complete finding
- **WHEN** a checker reports an algorithm found at a known line of a config file
- **THEN** the finding contains every field listed above, with the line number set

#### Scenario: Summary finding
- **WHEN** a checker reports an overview of several findings
- **THEN** that finding is marked as a summary
