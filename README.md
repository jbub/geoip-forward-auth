# geoip-forward-auth

Traefik ForwardAuth service that allows or denies requests by client IP or country.

## Client IP strategies

| `CLIENT_IP_STRATEGY` | How it picks the client IP | Requires `TRUSTED_PROXIES` |
| --- | --- | --- |
| `remote-addr` (default) | Uses the IP of the peer directly connected to the service. | No |
| `depth` | Counts from the right of `X-Forwarded-For` using `CLIENT_IP_STRATEGY_DEPTH`. A depth of `1` picks the rightmost entry. | Yes |
| `pool` | Reads `X-Forwarded-For` from right to left and picks the first non-empty entry outside the exact IP list in `CLIENT_IP_STRATEGY_POOL`. | Yes |

## Traefik setup

When clients connect directly to Traefik, set `CLIENT_IP_STRATEGY=depth`,
`CLIENT_IP_STRATEGY_DEPTH=1`, and `forwardauth.trustForwardHeader=false`.
See [docker-compose.yml](docker-compose.yml) for an example.

`TRUSTED_PROXIES` is a comma-separated list of CIDRs for peers allowed to supply
`X-Forwarded-For`. Use the proxy's address (for example,
`172.30.0.2/32`) or a dedicated subnet shared only by the proxy and this service.
Set `COUNTRY_WHITELIST` or `CIDR_WHITELIST` to control client access.
