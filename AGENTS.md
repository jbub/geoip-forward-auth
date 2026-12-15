<!-- Maintainers: keep this short. Only write what an agent can't learn by reading the
repo, and would not look for. Prefer specific, checkable rules. No IMPORTANT/caps; if a
rule keeps being ignored, enforce it with a hook or permission rule instead. -->

# geoip-forward-auth

An HTTP service for Traefik ForwardAuth that allows or denies requests based on the client IP address and its GeoIP country.

## Commands

- Use Go 1.27 and run commands from the repository root.
- Run `go test -v ./...` and `golangci-lint run` to match CI. CI uses
  golangci-lint v2.14. The Go tests need neither Docker nor a GeoIP database.
- Run `go build ./...` to check compilation or `go run . server --help` to
  inspect the available flags and environment variables.
- Run `docker compose up --build` for a local Traefik integration check. Place
  `IP2LOCATION-LITE-DB1.IPV6.BIN` in the repository root first. Compose mounts
  this local database into the auth service.

## Code style

Write simple, idiomatic Go that reads top to bottom.

- Name types by what they are, so a reader outside the package understands
  them from the name alone.
- Name variables and parameters with clear, short, common abbreviations: `req` not
  `request`, `stmt` not `statement`, `db` not `database`, `exec` not `execute`. Keep the
  full word for types, exported names and comments.
- Write small functions that do one thing, named by what they do, with one level of
  abstraction each. Extract a block as soon as it deserves a name or needs a comment to
  explain it. Order functions so callers come before callees.
- Declarative setup, such as CLI flag and command definitions, is data, not logic. Keep it
  inline in the command's constructor.
- Put each element of a slice literal, each entry of a map literal and each
  field of a struct literal on its own line with a trailing comma, even when there is only one.
- Choose the plain version over the clever one. Don't pack logic into a single line;
  spread it over several statements or a named function. Function bodies always start
  on their own line, even when they only return a constant.
- No `bool` parameters that switch what a function does. Write two functions with
  names that say which behaviour each one has.
- Group three or more related parameters into a struct. Never split a constructor to get under the limit.
- Comment only what the code can't say, such as the intent behind a decision. No doc
  comments that restate the name.
- Prefer a `switch` over maps of closures or visitors when dispatching on a type or kind.
  A flat switch whose cases are one line each counts as small.
- Add an interface only when two real implementations exist, and declare it where it is used.
- No reflection, `init()`, package-level mutable state, struct-tag tricks or code
  generation.
- Use modern standard library helpers (`slices`, `maps`, `min`/`max`, `for range n`,
  `errors.Join`). Write custom iterators (`iter.Seq`) only when they bring a real
  benefit, such as streaming large input or a clearly simpler design. Add new generic
  types only when they remove real duplication.
- Prefer the standard library. When an external package clearly makes sense, ask before adding it.
