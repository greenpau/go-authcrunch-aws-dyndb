# AuthCrunch plugins for AWS DynamoDB

Go backends for AuthCrunch API keys, password identities, browser-bound login
tickets, upstream OAuth login transactions, secret records, SMTP outboxes,
email-confirmed registration, refresh-token families, and encrypted File Vault.
The backends use the AWS SDK for Go v2 and can share a regional DynamoDB table.
File Vault keeps ciphertext chunks in private S3.

- [User guide](USER_GUIDE.md) for table setup, IAM, and Go integration.
- [Developer guide](DEVELOPER.md) for testing, CI, and releases.
- [Caddy Security companion](https://github.com/greenpau/caddy-security-aws-dyndb)
  for Caddyfile and native Caddy configuration.

Requires Go 1.26 or later. This project is licensed under the [Apache License
2.0](LICENSE).

Use `make version-check` to verify the planned module version and
`make test-unit` to run the pinned `tested` coverage gate. The developer guide
shows how to run the DynamoDB Local suite and read both reports.

## Reporting issues

Submit issues for this project in the [Caddy Security issue tracker](https://github.com/greenpau/caddy-security/issues).
