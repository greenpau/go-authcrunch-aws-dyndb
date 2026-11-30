# Configuration Parsers

Every configurable category exposes a reusable `parser` subpackage. Use
`dynamo/parser.Decode` for the common table, namespace, region, endpoint, and
timeout fields. The category parser owns additional fields and delegates
structured declarations such as ticket attachments to the owning upstream
parser. Reject duplicates, unknown names, extra arguments, and missing required
inputs. Return a normalized typed config after pure validation.

Keep parsing and descriptor construction free of AWS access. Constructors open
a validated regional table and verify capability-specific readiness. Native
JSON and directive adaptation must reach the same typed validation and defaults.
Cover parsing success, invalid fields, and a real consumer that applies the
resulting config.
