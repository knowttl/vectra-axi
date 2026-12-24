# Permissions

The API role or token you configure decides what the CLI can read and change.
The CLI does not grant API permissions, so configure the deployment's API role for the resources you need.
Optional profile [write restrictions](writes.md#write-scopes) and `VECTRA_AXI_READ_ONLY` can narrow that further.

| Access | Required upstream permission |
| --- | --- |
| QUX token reads | Personal API token with read access to the requested resource |
| QUX OAuth reads | API client credentials on appliance 9.1+ with the requested resource access |
| RUX reads | OAuth API client with read access to the requested resource; subscriptions may further restrict routes |
| Named writes | Mutation permission for the requested operation, within any local [write restriction](writes.md#write-scopes) |
| [Raw `api` writes](writes.md#raw-api-writes) | Mutation permission for the requested route |

Permission names vary by deployment; the CLI does not prescribe a universal OAuth scope string.
Resource requests and OAuth exchanges send credentials and requested operation data only to the configured HTTPS origin.
Read results leave the CLI through stdout for your terminal or agent to consume.
Credentials are referenced from environment variables or protected files, never stored by the CLI or printed as values.
There is no login command or persistent credential cache.

