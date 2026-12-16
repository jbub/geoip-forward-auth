# geoip-forward-auth

geoip-forward-auth checks the client's IP address or country before Traefik
forwards a request to your application. Traefik calls `GET /auth`. The service
returns `200 OK` to allow the request or `403 Forbidden` to deny it.

## Quick start with Docker Compose

1. Download the IPv6 BIN edition of IP2Location LITE DB1. [Database download](https://lite.ip2location.com/database/db1-ip-country)
2. Extract `IP2LOCATION-LITE-DB1.IPV6.BIN` into the repository root.
3. Run this command from the repository root.

   ```sh
   docker compose up --build
   ```

4. Open [whoami.localhost:8000](http://whoami.localhost:8000).

The [Compose example](docker-compose.yml) uses `depth` with a depth of `1`
and allows clients from Slovakia and Austria. Edit `COUNTRY_WHITELIST` or
`CIDR_WHITELIST` in the Compose file to test your own access rules.

## Configure Traefik

Point ForwardAuth at the service's `/auth` endpoint. In the Compose example,
the URL is `http://geoip-forward-auth:8080/auth`.

When clients connect directly to Traefik, use these settings from the example.

| Where | Settings |
| --- | --- |
| geoip-forward-auth | `CLIENT_IP_STRATEGY=depth` and `CLIENT_IP_STRATEGY_DEPTH=1` |
| Traefik ForwardAuth | `trustForwardHeader=false` |

Set `TRUSTED_PROXIES` to a comma-separated list of proxy CIDRs. Use the proxy's
address, such as `172.30.0.2/32`, or a dedicated subnet shared by the proxy and
the auth service.

## Client IP strategies

| `CLIENT_IP_STRATEGY` | How it selects the client IP | Requires `TRUSTED_PROXIES` |
| --- | --- | --- |
| `remote-addr` (default) | Uses the IP of the peer that connects to the auth service. | No |
| `depth` | Counts from the right of `X-Forwarded-For` using `CLIENT_IP_STRATEGY_DEPTH`. A depth of `1` selects the rightmost entry. | Yes |
| `pool` | Reads `X-Forwarded-For` from right to left and skips blanks and IPs matching any address or CIDR in `CLIENT_IP_STRATEGY_POOL`. | Yes |

The service denies the request if `depth` or `pool` cannot select a valid
client IP from `X-Forwarded-For`.

## Access rules

After selecting the client IP, the service checks these rules in order.

1. Allow IPs that match a range in `CIDR_WHITELIST`.
2. Allow private IPs if `ALLOW_PRIVATE=true`.
3. Allow countries in `COUNTRY_WHITELIST`.
4. Deny countries in `COUNTRY_BLACKLIST` and all remaining requests.

Separate CIDRs and country codes with commas. The service matches country
codes without regard to case.

## GeoIP databases

| `COUNTRY_RESOLVER` | Database path setting |
| --- | --- |
| `ip2location` (default) | `IP2LOCATION_DATABASE` for the IP2Location BIN file |
| `maxmind` | `MAXMIND_DATABASE` for the MaxMind MMDB file |

Run `go run . server --help` to see all flags and environment variables.
