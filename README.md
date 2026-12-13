# Vevos Ruby SDK

A server-side OpenID Connect client for Ruby applications, including Rails and
Sinatra. It uses discovery and Authorization Code with PKCE S256. ID tokens are
verified with the configured RS256 or ML-DSA-87 algorithm.

## Requirements and installation

Ruby 3.2 or later and a Vevos client with an exact registered redirect URI are
required. ML-DSA-87 requires Ruby's OpenSSL binding to use OpenSSL 3.5 or later
with ML-DSA enabled. The selected algorithm must match the client's Vevos
configuration.

This gem has not been published to RubyGems. In a local application's Gemfile:

```ruby
gem "vevos", path: "/path/to/vevos-ruby"
```

Then run `bundle install`.

## Configuration and login

```ruby
require "vevos"

client = Vevos::Client.new(
  issuer: "https://auth.example.com",
  client_id: "my-app",
  client_secret: ENV["VEVOS_CLIENT_SECRET"], # nil for public clients
  redirect_uri: "https://app.example.com/auth/callback",
  signing_algorithm: "RS256" # or "ML-DSA-87"
)

url, transaction = client.start
# Store transaction on the server, bound to this browser session and expiring
# after a few minutes; then redirect the browser to url.

# On callback: atomically retrieve and delete the transaction first, including
# when validation fails. callback_url includes the original query string.
tokens, claims = client.complete(callback_url, transaction)
# claims["sub"] is the verified identity. Keep tokens on the server.
```

Construction performs discovery; reuse the client rather than creating one per
request. SDK, HTTP, OAuth and signature errors propagate to the caller. Reject
the login on any error and do not retry an authorization code after an error or
timeout.

### Rails integration sketch

This illustrates the framework boundary. `transaction_store` is an
application-provided server-side store: `put(session_id, transaction, ttl:)`
stores with expiration and `take_once(session_id)` must atomically retrieve
and delete it (for example with Redis GETDEL). Do not store the transaction
in Rails' client-side cookie session.

```ruby
class VevosController < ApplicationController
  def login
    session[:vevos_session] ||= SecureRandom.urlsafe_base64(32)
    url, transaction = VEVOS_CLIENT.start
    transaction_store.put(session[:vevos_session], transaction, ttl: 300)
    redirect_to url, allow_other_host: true
  end

  def callback
    transaction = transaction_store.take_once(session[:vevos_session])
    return head :bad_request unless transaction

    tokens, claims = VEVOS_CLIENT.complete(request.fullpath, transaction)
    # Map [issuer, claims["sub"]] to a local user and establish a Rails session.
    # Store tokens server-side if needed; handle verification errors by rejecting login.
  end
end
```

The application must provide the store and user mapping, handle authentication
errors, protect its own endpoints against CSRF, and use secure session cookies
(`HttpOnly`, `Secure`, and an appropriate `SameSite` policy). The SDK does not
manage application sessions, transaction expiry or storage. Never reuse a
transaction or obtain it from callback parameters.

## Logout and limitations

End the local session first, then redirect to
`client.logout_url("https://app.example.com/signed-out")`. The redirect must be
allowed by Vevos. The provider may ask the user to confirm logout.

- Intended for backend applications; keep client secrets and tokens server-side.
- HTTPS is required except for loopback HTTP during development.
- Confidential clients use `client_secret_post`; public clients omit the secret.
- RS256 is the default. Algorithms are pinned and never silently downgraded.
- ML-DSA-87 tokens with `at_hash` are rejected; do not store large ID tokens in cookies.
- Vevos does not issue refresh tokens; initiate a new login to renew tokens.

## Tests

```sh
ruby -Ilib test/client_test.rb
```

The tests generate real RSA and ML-DSA keys and require an ML-DSA-capable
OpenSSL runtime. They use a simulated OIDC provider; test against your Vevos
deployment before production use.
